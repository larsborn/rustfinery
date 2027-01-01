//! `dnfields`: data of constant fields in the classes of .NET executables.

use std::collections::{HashMap, HashSet};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::dotnet::codepath::{is_printable, CodePath};
use crate::dotnet::error::DnError;
use crate::dotnet::header::{col, table, DotNetHeader, Heap, StrU, Tables};
use crate::dotnet::integer_from_ldc;
use crate::dotnet::signatures::{parse_signature, Signature, TypeSig};
use crate::error::{Error, Result};
use crate::extract::{Item, PathExtractor};
use crate::pyre::{Flags, Regex};
use crate::value::Value;

use super::{fail, handles_dotnet};

/// Extract data from constant field variables in classes of .NET executables.
#[derive(Default)]
pub struct DnFields;

#[derive(Clone, Debug)]
struct FieldInfo {
    type_name: String,
    elements: i64,
    size: i64,
    offset: usize,
}

/// A match of the pattern that loads a field with `ldtoken`: its start, the count, the type
/// token and table of `newarr`, and the token of the field that `stsfld` stores into.
struct LoadMatch {
    start: usize,
    count: i64,
    type_token: u32,
    type_table: u8,
    store: Option<u32>,
}

fn u24(data: &[u8]) -> u32 {
    data[0] as u32 | (data[1] as u32) << 8 | (data[2] as u32) << 16
}

/// The matches of
/// `(\x20....|\x1F.|[\x17-\x1E])\x8D(...)([\x01\x02])\x25\xD0ttt\x04(?:.{0,12}?\x80(...)\x04)?`
/// in the order and with the overlap rules of `re.finditer`.
fn load_matches(data: &[u8], token: u32) -> Vec<LoadMatch> {
    let t = [(token & 0xFF) as u8, (token >> 8 & 0xFF) as u8, (token >> 16 & 0xFF) as u8];
    let at = |p: usize| -> Option<(LoadMatch, usize)> {
        let size = match *data.get(p)? {
            0x20 => 5,
            0x1F => 2,
            0x17..=0x1E => 1,
            _ => return None,
        };
        let q = p + size;
        let rest = data.get(q..q + 11)?;
        if rest[0] != 0x8D || !matches!(rest[4], 1 | 2) || rest[5] != 0x25 || rest[6] != 0xD0 || rest[7..10] != t || rest[10] != 0x04 {
            return None;
        }
        let mut end = q + 11;
        let mut store = None;
        for gap in 0..=12 {
            let s = end + gap;
            match data.get(s..s + 5) {
                Some(w) if w[0] == 0x80 && w[4] == 0x04 => {
                    store = Some(u24(&w[1..4]));
                    end = s + 5;
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
        Some((
            LoadMatch {
                start: p,
                count: integer_from_ldc(&data[p..q]),
                type_token: u24(&rest[1..4]),
                type_table: rest[4],
                store,
            },
            end,
        ))
    };
    let mut matches = Vec::new();
    let mut p = 0;
    while p < data.len() {
        match at(p) {
            Some((m, end)) => {
                matches.push(m);
                p = end;
            }
            None => p += 1,
        }
    }
    matches
}

/// A match of `\x72(?P<token>...)\x70(?:\x6F(?P<function>...)\x0A)?\x80(?P<t>...)\x04` where
/// `t` is the token of one of the given fields.
struct StoreMatch {
    start: usize,
    token: u32,
    function: Option<u32>,
    field: u32,
}

fn store_matches(data: &[u8], fields: &HashSet<u32>) -> Vec<StoreMatch> {
    let target = |p: usize| -> Option<u32> {
        let w = data.get(p..p + 5)?;
        let t = u24(&w[1..4]);
        (w[0] == 0x80 && w[4] == 0x04 && fields.contains(&t)).then_some(t)
    };
    let at = |p: usize| -> Option<(StoreMatch, usize)> {
        let w = data.get(p..p + 5)?;
        if w[0] != 0x72 || w[4] != 0x70 {
            return None;
        }
        let token = u24(&w[1..4]);
        let q = p + 5;
        if let Some(f) = data.get(q..q + 5) {
            if f[0] == 0x6F && f[4] == 0x0A {
                if let Some(field) = target(q + 5) {
                    return Some((StoreMatch { start: p, token, function: Some(u24(&f[1..4])), field }, q + 10));
                }
            }
        }
        let field = target(q)?;
        Some((StoreMatch { start: p, token, function: None, field }, q + 5))
    };
    let mut matches = Vec::new();
    let mut p = 0;
    while p < data.len() {
        match at(p) {
            Some((m, end)) => {
                matches.push(m);
                p = end;
            }
            None => p += 1,
        }
    }
    matches
}

/// `sequence[index]` for a Python list, where a negative index counts from the end.
fn py_index<T>(items: &[T], index: i64) -> Option<&T> {
    let position = if index < 0 { index + items.len() as i64 } else { index };
    usize::try_from(position).ok().and_then(|k| items.get(k))
}

fn index_error() -> Error {
    Error::Index("list index out of range".into())
}

const SIZE_MAP: [(&str, i64); 5] = [
    ("^s?byte$", 1),
    ("^s?char$", 2),
    ("^[us]?int.?16$", 2),
    ("^[us]?int.?32$", 4),
    ("^[us]?int.?64$", 8),
];

struct Guesser<'t, 'a> {
    data: &'t [u8],
    tables: &'t Tables<'a>,
    cache: HashMap<Vec<u8>, FieldInfo>,
    matches: HashMap<u32, Vec<LoadMatch>>,
    sizes: Vec<Regex>,
}

impl<'t, 'a> Guesser<'t, 'a> {
    fn matches(&mut self, token: u32) -> &[LoadMatch] {
        let data = self.data;
        self.matches.entry(token).or_insert_with(|| load_matches(data, token))
    }

    /// The name of the field that `stsfld` stores into.
    fn store_name(&self, store: Option<u32>, args: &Args) -> Option<String> {
        let store = store?;
        match py_index(self.tables.table(table::FIELD), store as i64 - 1) {
            Some(field) => Some(field.str(col::FIELD_NAME).to_string()),
            None => {
                args.log_info("attempt to parse field name failed: list index out of range");
                None
            }
        }
    }

    /// `_guess_field_info`.
    fn field_info(
        &mut self,
        token: u32,
        signature: &[u8],
        field_name: &str,
        args: &Args,
    ) -> Result<Option<(String, FieldInfo)>> {
        if let Some(info) = self.cache.get(signature) {
            return Ok(Some((field_name.to_string(), info.clone())));
        }
        let candidates: Vec<(usize, i64, u32, u8, Option<u32>)> =
            self.matches(token).iter().map(|m| (m.start, m.count, m.type_token, m.type_table, m.store)).collect();
        for (start, count, j, r, store) in candidates {
            let rows = self.tables.table(r);
            let row = py_index(rows, j as i64 - 1).ok_or_else(index_error)?;
            let type_name = row.str(if r == table::TYPE_REF { col::TYPE_REF_NAME } else { col::TYPE_DEF_NAME }).to_string();
            let latin1: Vec<u8> = type_name.chars().map(|c| c as u32 as u8).collect();
            for (k, (_, size)) in SIZE_MAP.iter().enumerate() {
                if self.sizes[k].match_at(&latin1, 0, latin1.len()).is_none() {
                    continue;
                }
                let name = self.store_name(store, args).unwrap_or_else(|| field_name.to_string());
                let info = FieldInfo { type_name, elements: count, size: *size, offset: start };
                self.cache.insert(signature.to_vec(), info.clone());
                return Ok(Some((name, info)));
            }
        }
        Ok(None)
    }

    /// `_guess_array_info`.
    fn array_info(
        &mut self,
        token: u32,
        signature: &[u8],
        element_name: String,
        element_size: i64,
        field_name: &str,
        args: &Args,
    ) -> Option<(String, FieldInfo)> {
        if let Some(info) = self.cache.get(signature) {
            return Some((field_name.to_string(), info.clone()));
        }
        let (start, count, store) = self.matches(token).first().map(|m| (m.start, m.count, m.store))?;
        let name = self.store_name(store, args).unwrap_or_else(|| field_name.to_string());
        let info = FieldInfo { type_name: element_name, elements: count, size: element_size, offset: start };
        self.cache.insert(signature.to_vec(), info.clone());
        Some((name, info))
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

impl PathExtractor for DnFields {
    fn unpack<'a>(&mut self, data: &'a Chunk, args: &Args, items: &mut Vec<Item<'a>>) -> Result<()> {
        let memory = &data.data[..];
        let mut header = DotNetHeader::new(memory, false).map_err(fail)?;
        header.tables().map_err(fail)?;
        let mut us: Option<Heap<StrU>> = header.meta.streams.stru.take();
        let tables = header.tables().map_err(fail)?;
        let fields = tables.table(table::FIELD_RVA);
        let mut cpaths = CodePath::new(&header).map_err(fail)?;
        let field_table = tables.table(table::FIELD);
        let mut sizes = Vec::new();
        for (pattern, _) in SIZE_MAP {
            sizes.push(Regex::new(pattern.as_bytes(), Flags::IGNORECASE)?);
        }
        let mut guesser = Guesser { data: memory, tables, cache: HashMap::new(), matches: HashMap::new(), sizes };
        let iwidth = fields.len().to_string().len();
        let mut remaining: Vec<bool> = vec![true; field_table.len()];
        let mut unpack: Vec<Item<'a>> = Vec::new();
        let mut name_count: HashMap<String, usize> = HashMap::new();
        for rv in fields {
            let row = tables.resolve(rv.index(col::FIELD_RVA_FIELD)).map_err(fail)?;
            *name_count.entry(row.str(col::FIELD_NAME).to_string()).or_default() += 1;
        }
        let name_width = fields.len().to_string().len();

        for (k, rv) in fields.iter().enumerate() {
            let index = rv.index(col::FIELD_RVA_FIELD).index as i64;
            let field = py_index(field_table, index - 1).ok_or_else(index_error)?;
            if index >= 1 && ((index - 1) as usize) < remaining.len() {
                remaining[(index - 1) as usize] = false;
            }
            if field.int(col::FIELD_FLAGS) & 0x100 == 0 {
                continue;
            }
            let mut fname = Some(field.str(col::FIELD_NAME).to_string());
            let signature = field.blob(col::FIELD_SIGNATURE);
            let rva = rv.int(col::FIELD_RVA_RVA);
            let offset = header.pe.rva_to_offset(rva as u64);
            let mut guess = None;
            if let Ok(Signature::Field { field_type, .. }) = parse_signature(signature) {
                match &field_type {
                    TypeSig::SzArray(element) => {
                        if let Some(size) = element.byte_size().filter(|s| *s > 0) {
                            let name = fname.clone().unwrap_or_default();
                            match guesser.array_info(index as u32, signature, element.name(), size as i64, &name, args) {
                                Some((n, g)) => {
                                    fname = Some(n);
                                    guess = Some(g);
                                }
                                None => fname = None,
                            }
                        }
                    }
                    other => {
                        if let Some(size) = other.byte_size().filter(|s| *s > 0) {
                            guess = Some(FieldInfo { type_name: other.name(), elements: 1, size: size as i64, offset: 0 });
                        }
                    }
                }
            }
            if guess.is_none() {
                let name = fname.clone();
                match guesser.field_info(index as u32, signature, name.as_deref().unwrap_or_default(), args)? {
                    Some((n, g)) => {
                        // A name of `None` stays `None` only where the cache answers.
                        fname = Some(n);
                        guess = Some(g);
                    }
                    None => fname = None,
                }
            }
            let (Some(guess), Some(mut fname)) = (guess, fname) else {
                args.log_warn(format!(
                    "field {:0width$} with signature {}: unable to guess type information",
                    k,
                    hex(signature),
                    width = iwidth
                ));
                continue;
            };
            if !is_printable(&fname) || name_count.get(&fname).copied().unwrap_or(0) > 1 {
                fname = format!("Field{:0width$}", k + 1, width = name_width);
            }
            let mut type_name = guess.type_name.to_lowercase();
            if guess.elements > 1 {
                type_name.push_str(&format!("[{}]", guess.elements));
            }
            args.log_debug(format!(
                "field {:0iw$}; token 0x{:06X}; RVA 0x{:04X}; count {}; type {}; name {}",
                k,
                index,
                rva,
                guess.elements,
                guess.type_name,
                fname,
                iw = iwidth
            ));
            let end = offset as i128 + guess.elements as i128 * guess.size as i128;
            let path = if guess.offset != 0 { cpaths.method_path(guess.offset as u64).map_err(fail)? } else { String::new() };
            let length = memory.len() as i128;
            let clamp = |x: i128| -> usize {
                let x = if x < 0 { (x + length).max(0) } else { x };
                x.min(length) as usize
            };
            let (s, e) = (clamp(offset as i128), clamp(end));
            let slice = if s < e { &memory[s..e] } else { &memory[0..0] };
            unpack.push(
                Item::new(format!("{}/{}", path, fname), slice)
                    .with("name", Value::Str(fname.clone()))
                    .with("type", Value::Str(type_name)),
            );
        }

        let remaining: Vec<u32> =
            remaining.iter().enumerate().filter(|(_, r)| **r).map(|(i, _)| i as u32).collect();
        let tokens: HashSet<u32> = remaining.iter().map(|i| i + 1).collect();
        let mut token_matches: HashMap<u32, Vec<StoreMatch>> = HashMap::new();
        for m in store_matches(memory, &tokens) {
            token_matches.entry(m.field - 1).or_default().push(m);
        }
        let member_refs = tables.table(table::MEMBER_REF);
        for index in remaining {
            let field = &field_table[index as usize];
            let name = field.str(col::FIELD_NAME).to_string();
            if field.int(col::FIELD_FLAGS) & 0x100 != 0 {
                args.log_warn(format!("field {} has RVA flag set, but no RVA was found", name));
            }
            let mut values: Vec<(Vec<u8>, Vec<usize>)> = Vec::new();
            for m in token_matches.get(&index).map(|v| &v[..]).unwrap_or(&[]) {
                // `fn_token and int(fn_token) - 1 or None`: an index of zero counts as `None`.
                let fn_index = m.function.map(|t| t as i64 - 1).filter(|i| *i != 0);
                if let Some(fn_index) = fn_index {
                    let member = py_index(member_refs, fn_index).ok_or_else(index_error)?;
                    let fn_name = member.str(col::MEMBER_REF_NAME);
                    if fn_name != "GetBytes" {
                        args.log_info(format!("skipping string assignment passing through call to {}", fn_name));
                        continue;
                    }
                }
                let heap = us
                    .as_mut()
                    .ok_or_else(|| DnError::Attribute("'NetMetaDataStreams' object has no attribute 'US'".into()))
                    .map_err(fail)?;
                let value = heap.get(m.token as i64).map_err(fail)?.into_bytes();
                match values.iter_mut().find(|(v, _)| *v == value) {
                    Some((_, offsets)) => offsets.push(m.start),
                    None => values.push((value, vec![m.start])),
                }
            }
            if values.len() != 1 {
                continue;
            }
            let (value, offsets) = values.pop().unwrap();
            for offset in offsets {
                let Ok(path) = cpaths.method_path(offset as u64) else {
                    continue;
                };
                unpack.push(
                    Item::new(format!("{}/{}", path, name), value.clone())
                        .with("name", Value::Str(name.clone()))
                        .with("type", Value::Str("string".into())),
                );
                break;
            }
        }
        unpack.sort_by(|a, b| a.path.cmp(&b.path));
        items.extend(unpack);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles_dotnet(data)
    }
}
