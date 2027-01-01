//! `QPDF`: a document read with qpdf 11.9 as pikepdf opens it.
//!
//! Objects are resolved lazily, as in qpdf: reading an object may trigger the reconstruction of
//! the cross-reference table, so the order in which the caller asks for objects matters for
//! damaged files, and the walk of `xtpdf` asks in the order of pikepdf.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

use super::filters;
use super::input::Input;
use super::object::{Dict, Obj, ObjGen, Stream};
use super::parser::{self, string_to_ll, Context, ParseError};
use super::tokenizer::{is_space, read_token};
use crate::pdf::crypt;

/// An error that qpdf reports with an exception.
#[derive(Debug, Clone)]
pub enum QpdfError {
    /// `QPDFExc` of the kind "damaged PDF".
    Damaged(String),
    /// `QPDFExc` of the kind "invalid password".
    Password,
    /// `QPDFExc` of the kind "unsupported".
    Unsupported(String),
    /// Any other exception (`std::exception`).
    Other(String),
}

impl std::fmt::Display for QpdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            QpdfError::Damaged(m) | QpdfError::Unsupported(m) | QpdfError::Other(m) => write!(f, "{}", m),
            QpdfError::Password => write!(f, "invalid password"),
        }
    }
}

impl From<ParseError> for QpdfError {
    fn from(e: ParseError) -> QpdfError {
        QpdfError::Other(e.0)
    }
}

type QResult<T> = Result<T, QpdfError>;

fn damaged(message: impl Into<String>) -> QpdfError {
    QpdfError::Damaged(message.into())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum XrefEntry {
    /// A default entry that `std::map::operator[]` inserts; it cannot be resolved.
    Unknown,
    Uncompressed(usize),
    Compressed(i32, i32),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Method {
    None,
    Rc4,
    Aes,
    AesV3,
    Unknown,
}

struct Encryption {
    v: i64,
    encrypt_metadata: bool,
    key: Vec<u8>,
    crypt_filters: BTreeMap<Vec<u8>, Method>,
    cf_stream: Method,
    cf_string: Method,
}

/// The decode level of qpdf.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
pub enum DecodeLevel {
    None,
    Generalized,
    Specialized,
}

pub struct Document {
    input: Input,
    pub pdf_version: String,
    xref: BTreeMap<ObjGen, XrefEntry>,
    deleted: BTreeSet<i32>,
    trailer: Option<Obj>,
    cache: BTreeMap<ObjGen, Option<Rc<Obj>>>,
    resolving: HashSet<ObjGen>,
    resolved_objstms: HashSet<i32>,
    reconstructed: bool,
    fixed_dangling: bool,
    encrypted: bool,
    enc: Option<Encryption>,
    all_pages: Vec<Obj>,
    pushed_inherited: bool,
}

/// What the parser of an object reads it for: an object of the file (whose strings may need
/// decryption) or something else.
struct ParseCtx<'d> {
    doc: &'d mut Document,
    og: Option<ObjGen>,
}

impl Context for ParseCtx<'_> {
    fn get_object(&mut self, id: i32, gen: i32) -> Obj {
        self.doc.get_object((id, gen))
    }

    fn decrypt(&mut self, value: Vec<u8>) -> Vec<u8> {
        match self.og {
            Some(og) => self.doc.decrypt_string(value, og),
            None => value,
        }
    }

    fn encrypted(&self) -> bool {
        self.og.is_some() && self.doc.encrypted
    }
}

/// A place in the document that holds an object: the trailer, an indirect object, or an item
/// of a direct array or dictionary in one of those.
#[derive(Clone, Debug)]
pub enum Loc {
    Trailer,
    Indirect(ObjGen),
    Key(Box<Loc>, Vec<u8>),
    Index(Box<Loc>, usize),
}

impl Document {
    /// `pikepdf.open(stream, password=...)`: `QPDF::processInputSource` with recovery, then
    /// `pushInheritedAttributesToPage`.
    pub fn open(data: &[u8], password: &[u8]) -> QResult<Document> {
        let mut doc = Document {
            input: Input::new(Rc::new(data.to_vec())),
            pdf_version: String::new(),
            xref: BTreeMap::new(),
            deleted: BTreeSet::new(),
            trailer: None,
            cache: BTreeMap::new(),
            resolving: HashSet::new(),
            resolved_objstms: HashSet::new(),
            reconstructed: false,
            fixed_dangling: false,
            encrypted: false,
            enc: None,
            all_pages: Vec::new(),
            pushed_inherited: false,
        };
        doc.parse(password)?;
        doc.push_inherited_attributes_to_page()?;
        Ok(doc)
    }

    pub fn trailer(&self) -> Obj {
        self.trailer.clone().unwrap_or(Obj::Dict(Dict::new()))
    }

    // ------------------------------------------------------------------------------------------
    // parsing the file structure
    // ------------------------------------------------------------------------------------------

    fn parse(&mut self, password: &[u8]) -> QResult<()> {
        // Find the header anywhere in the first 1024 bytes of the file.
        let mut version = String::new();
        let mut header_at = None;
        {
            let mut check = |input: &mut Input| -> bool {
                let at = input.tell();
                let line = input.read_line(1024);
                let p = &line[5..];
                if let Some(v) = validate_pdf_version(p) {
                    version = v;
                    header_at = Some(at);
                    true
                } else {
                    false
                }
            };
            let mut input = self.input.clone();
            if !input.find_first(b"%PDF-", 0, 1024, &mut check) {
                version = "1.2".into();
            }
        }
        self.pdf_version = version;
        if let Some(at) = header_at.filter(|at| *at > 0) {
            let data = self.input.data()[at..].to_vec();
            self.input = Input::new(Rc::new(data));
        }

        let end_offset = self.input.len();
        let start_offset = end_offset.saturating_sub(1054);
        let mut xref_offset: i64 = 0;
        let mut found_value: Option<Vec<u8>> = None;
        {
            let mut check = |input: &mut Input| -> bool {
                let t1 = read_token(input, 0);
                if !t1.is_word("startxref") {
                    return false;
                }
                let t2 = read_token(input, 0);
                if !t2.is_integer() {
                    return false;
                }
                let last = input.last_offset();
                input.seek(last);
                true
            };
            let mut input = self.input.clone();
            if input.find_last(b"startxref", start_offset, 0, &mut check) {
                let t = read_token(&mut input, 0);
                found_value = Some(t.value);
            }
        }
        if let Some(value) = found_value {
            xref_offset =
                string_to_ll(&value).ok_or_else(|| QpdfError::Other("overflow converting startxref".into()))?;
        }

        let outcome = if xref_offset == 0 {
            Err(damaged("can't find startxref"))
        } else {
            match self.read_xref(xref_offset) {
                Ok(()) => Ok(()),
                Err(QpdfError::Other(m)) => Err(damaged(format!("error reading xref: {}", m))),
                Err(e) => Err(e),
            }
        };
        if let Err(e) = outcome {
            // Every exception while reading the cross-reference table leads to a reconstruction.
            self.reconstruct_xref(e)?;
        }
        self.initialize_encryption(password)
    }

    fn set_trailer(&mut self, obj: Obj) {
        if self.trailer.is_none() {
            self.trailer = Some(obj);
        }
    }

    fn reconstruct_xref(&mut self, e: QpdfError) -> QResult<()> {
        if self.reconstructed {
            return Err(e);
        }
        self.reconstructed = true;
        self.fixed_dangling = false;
        let to_delete: Vec<ObjGen> =
            self.xref.iter().filter(|(_, e)| matches!(e, XrefEntry::Uncompressed(_))).map(|(k, _)| *k).collect();
        for og in to_delete {
            self.xref.remove(&og);
        }
        let eof = self.input.len();
        let mut input = self.input.clone();
        input.seek(0);
        let mut line_start = 0usize;
        const MAX_LEN: usize = 100;
        while input.tell() < eof {
            input.find_and_skip_next_eol();
            let next_line_start = input.tell();
            input.seek(line_start);
            let t1 = read_token(&mut input, MAX_LEN);
            let token_start = input.tell() as i64 - t1.value.len() as i64;
            if token_start >= next_line_start as i64 {
                // wait until we get to the line containing this token
            } else if t1.is_integer() {
                let t2 = read_token(&mut input, MAX_LEN);
                if t2.is_integer() && read_token(&mut input, MAX_LEN).is_word("obj") {
                    let obj = string_to_int(&t1.value)?;
                    let gen = string_to_int(&t2.value)?;
                    self.insert_reconstructed_xref_entry(obj, token_start as usize, gen);
                }
            } else if self.trailer.is_none() && t1.is_word("trailer") {
                self.input.seek(input.tell());
                let t = self.read_trailer()?;
                input.seek(self.input.tell());
                if matches!(t, Obj::Dict(_)) {
                    self.set_trailer(t);
                }
            }
            input.seek(next_line_start);
            line_start = next_line_start;
        }
        self.deleted.clear();

        if self.trailer.is_none() {
            let mut max_offset = 0usize;
            let candidates: Vec<(ObjGen, usize)> = self
                .xref
                .iter()
                .filter_map(|(og, e)| match e {
                    XrefEntry::Uncompressed(offset) => Some((*og, *offset)),
                    _ => None,
                })
                .collect();
            for (og, offset) in candidates {
                let Ok(value) = self.value_of(og) else { continue };
                let Obj::Stream(stream) = value.as_ref() else { continue };
                let dict = stream.dict.clone();
                let is_xref = match dict.get(b"/Type".as_slice()) {
                    Some(t) => self.deref(t).is_name("/XRef"),
                    None => false,
                };
                if !is_xref {
                    continue;
                }
                if offset > max_offset {
                    max_offset = offset;
                    self.set_trailer(Obj::Dict(dict));
                }
            }
            if max_offset > 0 {
                if self.read_xref(max_offset as i64).is_err() {
                    return Err(damaged("error decoding candidate xref stream while recovering damaged file"));
                }
            }
        }
        if self.trailer.is_none() {
            return Err(damaged("unable to find trailer dictionary while recovering damaged file"));
        }
        Ok(())
    }

    fn read_xref(&mut self, mut xref_offset: i64) -> QResult<()> {
        let mut visited: HashSet<i64> = HashSet::new();
        while xref_offset != 0 {
            visited.insert(xref_offset);
            let offset = usize::try_from(xref_offset).unwrap_or(usize::MAX);
            self.input.seek(offset);
            loop {
                match self.input.read_byte() {
                    Some(ch) if is_space(ch) => {}
                    Some(_) => {
                        self.input.unread_ch();
                        break;
                    }
                    None => break,
                }
            }
            let mut buf = [0u8; 7];
            let read = self.input.read(6).to_vec();
            buf[..read.len()].copy_from_slice(&read);
            if &buf[..4] == b"xref" && is_space(buf[4]) {
                let mut skip = 4;
                while is_space(buf[skip]) {
                    skip += 1;
                }
                xref_offset = self.read_xref_table(offset.saturating_add(skip))?;
            } else {
                xref_offset = self.read_xref_stream(xref_offset)?;
            }
            if visited.contains(&xref_offset) {
                return Err(damaged("loop detected following xref tables"));
            }
        }
        let Some(trailer) = self.trailer.clone() else {
            return Err(damaged("unable to find trailer while reading xref"));
        };
        // The size check only warns.
        let _ = trailer;
        self.deleted.clear();
        // Keep only the highest generation of every object.
        let mut last: Option<ObjGen> = None;
        let keys: Vec<ObjGen> = self.xref.keys().copied().collect();
        for og in keys {
            if let Some(l) = last {
                if og.0 == l.0 && og.0 > 0 {
                    self.remove_object(l);
                }
            }
            last = Some(og);
        }
        Ok(())
    }

    fn remove_object(&mut self, og: ObjGen) {
        self.xref.remove(&og);
        self.cache.remove(&og);
    }

    fn read_xref_table(&mut self, xref_offset: usize) -> QResult<i64> {
        let mut deleted_items: Vec<ObjGen> = Vec::new();
        self.input.seek(xref_offset);
        loop {
            let mut line = self.input.read(50).to_vec();
            if let Some(nul) = line.iter().position(|b| *b == 0) {
                line.truncate(nul);
            }
            let Some((obj, num, bytes)) = parse_xref_first(&line)? else {
                return Err(damaged("xref syntax invalid"));
            };
            let last = self.input.last_offset();
            self.input.seek(last + bytes);
            let mut i = obj as i64;
            while i - (num as i64) < obj as i64 {
                let entry = self.input.read_line(30);
                let Some((f1, f2, kind)) = parse_xref_entry(&entry)? else {
                    return Err(damaged(format!("invalid xref entry (obj={})", i)));
                };
                let id = i32::try_from(i).map_err(|_| QpdfError::Other("integer out of range".into()))?;
                if kind == b'f' {
                    deleted_items.push((id, f2));
                } else {
                    self.insert_xref_entry(id, 1, f1, f2)?;
                }
                i += 1;
            }
            let pos = self.input.tell();
            if read_token(&mut self.input, 0).is_word("trailer") {
                break;
            } else {
                self.input.seek(pos);
            }
        }
        let cur_trailer = self.read_trailer()?;
        let Obj::Dict(cur) = &cur_trailer else {
            return Err(damaged("expected trailer dictionary"));
        };
        let cur = cur.clone();
        if self.trailer.is_none() {
            self.set_trailer(cur_trailer.clone());
            let size = self.dict_get(&cur, "/Size");
            if matches!(size, Obj::Null) {
                return Err(damaged("trailer dictionary lacks /Size key"));
            }
            if !matches!(size, Obj::Int(_)) {
                return Err(damaged("/Size key in trailer dictionary is not an integer"));
            }
        }
        let xrefstm = self.dict_get(&cur, "/XRefStm");
        if !matches!(xrefstm, Obj::Null) {
            match xrefstm {
                Obj::Int(v) => {
                    self.read_xref_stream(v)?;
                }
                _ => return Err(damaged("invalid /XRefStm")),
            }
        }
        for og in deleted_items {
            self.insert_free_xref_entry(og);
        }
        let prev = self.dict_get(&cur, "/Prev");
        match prev {
            Obj::Null => Ok(0),
            Obj::Int(v) => Ok(v),
            _ => Err(damaged("/Prev key in trailer dictionary is not an integer")),
        }
    }

    fn read_xref_stream(&mut self, xref_offset: i64) -> QResult<i64> {
        let offset = usize::try_from(xref_offset).unwrap_or(usize::MAX);
        let xref_obj = match self.read_object_at_offset(false, offset, (0, 0), true) {
            Ok(obj) => Some(obj),
            Err(QpdfError::Damaged(_)) => None,
            Err(e) => return Err(e),
        };
        if let Some(Obj::Stream(stream)) = &xref_obj {
            let ty = self.dict_get(&stream.dict, "/Type");
            if ty.is_name("/XRef") {
                return self.process_xref_stream(xref_offset, stream);
            }
        }
        Err(damaged("xref not found"))
    }

    fn process_xref_stream(&mut self, _xref_offset: i64, stream: &Stream) -> QResult<i64> {
        let dict = stream.dict.clone();
        let w_obj = self.dict_get(&dict, "/W");
        let index_obj = self.dict_get(&dict, "/Index");
        let size_obj = self.dict_get(&dict, "/Size");
        let w_items = match &w_obj {
            Obj::Array(items) => items.iter().map(|i| self.deref(i)).collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        let ok = w_items.len() >= 3
            && w_items[..3].iter().all(|i| matches!(i, Obj::Int(_)))
            && matches!(size_obj, Obj::Int(_))
            && matches!(index_obj, Obj::Array(_) | Obj::Null);
        if !ok {
            return Err(damaged("Cross-reference stream does not have proper /W and /Index keys"));
        }
        let mut w = [0usize; 3];
        let mut entry_size = 0usize;
        for i in 0..3 {
            let v = clamp_int(w_items[i].as_int().unwrap());
            if v > 8 {
                return Err(damaged("Cross-reference stream's /W contains impossibly large values"));
            }
            // A negative width converts to a huge size_t in qpdf.
            if v < 0 {
                return Err(damaged("Cross-reference stream claims to contain too many entries"));
            }
            w[i] = v as usize;
            entry_size += w[i];
        }
        if entry_size == 0 {
            return Err(damaged("Cross-reference stream's /W indicates entry size of 0"));
        }
        let max_num_entries = u64::MAX / entry_size as u64;
        let mut indx: Vec<i64> = Vec::new();
        if let Obj::Array(items) = &index_obj {
            let n = items.len();
            if n % 2 == 1 || n < 2 {
                return Err(damaged("Cross-reference stream's /Index has an invalid number of values"));
            }
            for (i, item) in items.iter().enumerate() {
                match self.deref(item) {
                    Obj::Int(v) => indx.push(v),
                    _ => return Err(damaged(format!("Cross-reference stream's /Index's item {} is not an integer", i))),
                }
            }
        } else {
            indx.push(0);
            indx.push(size_obj.as_int().unwrap());
        }
        let mut num_entries: u64 = 0;
        let mut i = 1;
        while i < indx.len() {
            // qpdf compares as signed long long against an unsigned bound.
            let limit = max_num_entries - num_entries;
            if indx[i] > i64::try_from(limit).unwrap_or(i64::MAX) {
                return Err(damaged("Cross-reference stream claims to contain too many entries"));
            }
            num_entries = num_entries.wrapping_add(indx[i] as u64);
            i += 2;
        }
        let expected_size = (entry_size as u64).wrapping_mul(num_entries);
        let data = self
            .stream_data(stream, DecodeLevel::Specialized)
            .map_err(|e| match e {
                QpdfError::Damaged(m) => QpdfError::Damaged(m),
                other => QpdfError::Other(other.to_string()),
            })?;
        let actual_size = data.len() as u64;
        if expected_size != actual_size && expected_size > actual_size {
            return Err(damaged(format!(
                "Cross-reference stream data has the wrong size; expected = {}; actual = {}",
                expected_size, actual_size
            )));
        }
        let mut cur_chunk = 0usize;
        let mut chunk_count: i64 = 0;
        for i in 0..num_entries as usize {
            let entry = &data[entry_size * i..entry_size * (i + 1)];
            let mut fields = [0i64; 3];
            let mut p = 0usize;
            for j in 0..3 {
                fields[j] = 0;
                if j == 0 && w[0] == 0 {
                    fields[0] = 1;
                }
                for _ in 0..w[j] {
                    fields[j] = fields[j].wrapping_shl(8).wrapping_add(entry[p] as i64);
                    p += 1;
                }
            }
            let obj = clamp_to_int_checked(indx[cur_chunk])?;
            if obj < 0 || (i32::MAX as i64 - obj) < chunk_count {
                return Err(QpdfError::Other(format!(
                    "adding {} to {} while computing index in xref stream would cause an integer overflow",
                    chunk_count, obj
                )));
            }
            let obj = (obj + chunk_count) as i32;
            chunk_count += 1;
            if chunk_count >= indx[cur_chunk + 1] {
                cur_chunk += 2;
                chunk_count = 0;
            }
            if obj == 0 {
                // the first item of the table
            } else if fields[0] == 0 {
                self.insert_free_xref_entry((obj, 0));
            } else {
                let f0 = i32::try_from(fields[0]).map_err(|_| QpdfError::Other("integer out of range".into()))?;
                let f2 = i32::try_from(fields[2]).map_err(|_| QpdfError::Other("integer out of range".into()))?;
                self.insert_xref_entry(obj, f0, fields[1], f2)?;
            }
        }
        if self.trailer.is_none() {
            self.set_trailer(Obj::Dict(dict.clone()));
        }
        let prev = self.dict_get(&dict, "/Prev");
        match prev {
            Obj::Null => Ok(0),
            Obj::Int(v) => Ok(v),
            _ => Err(damaged("/Prev key in xref stream dictionary is not an integer")),
        }
    }

    fn insert_xref_entry(&mut self, obj: i32, f0: i32, f1: i64, f2: i32) -> QResult<()> {
        if self.deleted.contains(&obj) {
            return Ok(());
        }
        let og = (obj, if f0 == 2 { 0 } else { f2 });
        if self.xref.contains_key(&og) {
            return Ok(());
        }
        match f0 {
            1 => {
                self.xref.insert(og, XrefEntry::Uncompressed(usize::try_from(f1).unwrap_or(usize::MAX)));
            }
            2 => {
                let stream = i32::try_from(f1).map_err(|_| QpdfError::Other("integer out of range".into()))?;
                self.xref.insert(og, XrefEntry::Compressed(stream, f2));
            }
            _ => {
                // qpdf has inserted a default entry before it throws.
                self.xref.insert(og, XrefEntry::Unknown);
                return Err(damaged(format!("unknown xref stream entry type {}", f0)));
            }
        }
        Ok(())
    }

    fn insert_free_xref_entry(&mut self, og: ObjGen) {
        if !self.xref.contains_key(&og) {
            self.deleted.insert(og.0);
        }
    }

    fn insert_reconstructed_xref_entry(&mut self, obj: i32, f1: usize, f2: i32) {
        if !(obj > 0 && obj <= i32::MAX - 1 && 0 <= f2 && f2 < 65535) {
            return;
        }
        if !self.deleted.contains(&obj) {
            self.xref.insert((obj, f2), XrefEntry::Uncompressed(f1));
        }
    }

    fn read_trailer(&mut self) -> QResult<Obj> {
        let offset = self.input.tell();
        let (object, empty) = {
            let mut input = self.input.clone();
            let mut ctx = ParseCtx { doc: self, og: None };
            let result = parser::parse(&mut input, &mut ctx)?;
            self.input = input;
            result
        };
        if !empty && matches!(object, Obj::Dict(_)) {
            // A stream keyword after the trailer only warns, but the token is consumed.
            let _ = read_token(&mut self.input, 0);
        }
        self.input.set_last_offset(offset);
        Ok(object)
    }

    // ------------------------------------------------------------------------------------------
    // objects
    // ------------------------------------------------------------------------------------------

    /// `QPDF::getObject`: a reference to the object, registered in the cache without resolving.
    pub fn get_object(&mut self, og: ObjGen) -> Obj {
        self.cache.entry(og).or_insert(None);
        Obj::Ref(og.0, og.1)
    }

    fn is_unresolved(&self, og: ObjGen) -> bool {
        !matches!(self.cache.get(&og), Some(Some(_)))
    }

    fn update_cache(&mut self, og: ObjGen, obj: Obj) {
        self.cache.insert(og, Some(Rc::new(obj)));
    }

    /// `QPDF::resolve`.
    pub fn resolve(&mut self, og: ObjGen) {
        if !self.is_unresolved(og) {
            return;
        }
        if self.resolving.contains(&og) {
            self.update_cache(og, Obj::Null);
            return;
        }
        self.resolving.insert(og);
        if let Some(entry) = self.xref.get(&og).copied() {
            let outcome = match entry {
                XrefEntry::Uncompressed(offset) => self.read_object_at_offset(true, offset, og, false).map(|_| ()),
                XrefEntry::Compressed(stream, _) => self.resolve_objects_in_stream(stream),
                XrefEntry::Unknown => Err(damaged("object has unexpected xref entry type")),
            };
            // Errors only warn; the object becomes null.
            let _ = outcome;
        }
        if self.is_unresolved(og) {
            self.update_cache(og, Obj::Null);
        }
        self.resolving.remove(&og);
    }

    /// The value of an indirect object.
    pub fn value_of(&mut self, og: ObjGen) -> QResult<Rc<Obj>> {
        self.resolve(og);
        Ok(self.cache.get(&og).cloned().flatten().unwrap_or_else(|| Rc::new(Obj::Null)))
    }

    /// The object itself if it is direct, or the value of the indirect object.
    pub fn deref(&mut self, obj: &Obj) -> Obj {
        match obj {
            Obj::Ref(n, g) => {
                let value = self.value_of((*n, *g)).unwrap_or_else(|_| Rc::new(Obj::Null));
                value.as_ref().clone()
            }
            other => other.clone(),
        }
    }

    /// `getKey` of a dictionary, resolved.
    pub fn dict_get(&mut self, dict: &Dict, key: &str) -> Obj {
        match dict.get(key.as_bytes()) {
            Some(v) => self.deref(v),
            None => Obj::Null,
        }
    }

    fn read_object_at_offset(
        &mut self,
        try_recovery: bool,
        offset: usize,
        exp_og: ObjGen,
        skip_cache_if_in_xref: bool,
    ) -> QResult<Obj> {
        let mut try_recovery = try_recovery;
        let check_og = exp_og.0 != 0;
        if !check_og {
            try_recovery = false;
        }
        if offset == 0 {
            return Ok(Obj::Null);
        }
        self.input.seek(offset);
        let tobjid = read_token(&mut self.input, 0);
        let tgen = read_token(&mut self.input, 0);
        let tobj = read_token(&mut self.input, 0);
        let header: QResult<ObjGen> = (|| {
            if !(tobjid.is_integer() && tgen.is_integer() && tobj.is_word("obj")) {
                return Err(damaged("expected n n obj"));
            }
            let objid = string_to_int(&tobjid.value)?;
            let generation = string_to_int(&tgen.value)?;
            let og = (objid, generation);
            if objid == 0 {
                return Err(damaged("object with ID 0"));
            }
            if check_og && exp_og != og && try_recovery {
                return Err(damaged(format!("expected {} {} obj", exp_og.0, exp_og.1)));
            }
            Ok(og)
        })();
        let og = match header {
            Ok(og) => og,
            Err(e @ QpdfError::Damaged(_)) if try_recovery => {
                self.reconstruct_xref(e)?;
                if let Some(XrefEntry::Uncompressed(new_offset)) = self.xref.get(&exp_og).copied() {
                    return self.read_object_at_offset(false, new_offset, exp_og, false);
                }
                return Ok(Obj::Null);
            }
            Err(e) => return Err(e),
        };
        let oh = self.read_object(og)?;
        if self.is_unresolved(og) {
            loop {
                match self.input.read_byte() {
                    Some(ch) if is_c_space(ch) => {}
                    Some(_) => {
                        let p = self.input.tell();
                        self.input.seek(p - 1);
                        break;
                    }
                    None => return Err(damaged("EOF after endobj")),
                }
            }
            if !(skip_cache_if_in_xref && self.xref.contains_key(&og)) {
                self.update_cache(og, oh.clone());
            }
        }
        Ok(oh)
    }

    fn read_object(&mut self, og: ObjGen) -> QResult<Obj> {
        let offset = self.input.tell();
        let (object, empty) = {
            let mut input = self.input.clone();
            let mut ctx = ParseCtx { doc: self, og: Some(og) };
            let result = parser::parse(&mut input, &mut ctx)?;
            self.input = input;
            result
        };
        if empty {
            return Ok(object);
        }
        let mut token = read_token(&mut self.input, 0);
        let mut object = object;
        if let Obj::Dict(dict) = &object {
            if token.is_word("stream") {
                let dict = dict.clone();
                object = self.read_stream(dict, og, offset)?;
                token = read_token(&mut self.input, 0);
            }
        }
        let _ = token; // a missing endobj only warns
        Ok(object)
    }

    fn read_stream(&mut self, dict: Dict, og: ObjGen, _offset: usize) -> QResult<Obj> {
        self.validate_stream_line_end();
        let stream_offset = self.input.tell();
        let length: Result<usize, QpdfError> = (|| {
            let length_obj = self.dict_get(&dict, "/Length");
            let Obj::Int(v) = length_obj else {
                return Err(damaged("stream dictionary lacks /Length key or it is not an integer"));
            };
            let length = if v < 0 { 0 } else { v as u64 };
            let length = usize::try_from(length).unwrap_or(usize::MAX);
            self.input.seek(stream_offset.saturating_add(length));
            if !read_token(&mut self.input, 0).is_word("endstream") {
                return Err(damaged("expected endstream"));
            }
            Ok(length)
        })();
        let length = match length {
            Ok(length) => length,
            Err(QpdfError::Damaged(_)) => self.recover_stream_length(stream_offset),
            Err(e) => return Err(e),
        };
        Ok(Obj::Stream(Box::new(Stream { og, dict, offset: stream_offset, length })))
    }

    fn validate_stream_line_end(&mut self) {
        loop {
            let Some(ch) = self.input.read_byte() else { return };
            if ch == b'\n' {
                return;
            }
            if ch == b'\r' {
                if let Some(ch) = self.input.read_byte() {
                    if ch != b'\n' {
                        self.input.unread_ch();
                    }
                }
                return;
            }
            if !is_space(ch) {
                self.input.unread_ch();
                return;
            }
        }
    }

    fn recover_stream_length(&mut self, stream_offset: usize) -> usize {
        let mut length = 0usize;
        let mut check = |input: &mut Input| -> bool {
            let t = read_token(input, 20);
            if t.is_word("endobj") || t.is_word("endstream") {
                let last = input.last_offset();
                input.seek(last);
                true
            } else {
                false
            }
        };
        let mut input = self.input.clone();
        if input.find_first(b"end", stream_offset, 0, &mut check) {
            length = input.tell() - stream_offset;
            let t = read_token(&mut input, 0);
            if t.value == b"endobj" {
                let last = input.last_offset();
                input.seek(last);
            }
        }
        self.input = input;
        length
    }

    fn resolve_objects_in_stream(&mut self, obj_stream_number: i32) -> QResult<()> {
        if self.resolved_objstms.contains(&obj_stream_number) {
            return Ok(());
        }
        self.resolved_objstms.insert(obj_stream_number);
        let og = (obj_stream_number, 0);
        self.get_object(og);
        let value = self.value_of(og)?;
        let Obj::Stream(stream) = value.as_ref() else {
            return Err(damaged(format!("supposed object stream {} is not a stream", obj_stream_number)));
        };
        let stream = stream.as_ref().clone();
        let n = self.dict_get(&stream.dict, "/N");
        let first = self.dict_get(&stream.dict, "/First");
        let (Obj::Int(n), Obj::Int(first)) = (n, first) else {
            return Err(damaged(format!("object stream {} has incorrect keys", obj_stream_number)));
        };
        let n = clamp_int(n);
        let first = clamp_int(first) as i64;
        let data = self.stream_data(&stream, DecodeLevel::Specialized)?;
        let mut input = Input::new(Rc::new(data));
        let mut offsets: BTreeMap<i32, i64> = BTreeMap::new();
        for _ in 0..n.max(0) {
            let tnum = read_token(&mut input, 0);
            let toffset = read_token(&mut input, 0);
            if !(tnum.is_integer() && toffset.is_integer()) {
                return Err(damaged("expected integer in object stream header"));
            }
            let num = string_to_int(&tnum.value)?;
            let offset = string_to_int(&toffset.value)? as i64;
            let total = offset + first;
            if total < i32::MIN as i64 || total > i32::MAX as i64 {
                return Err(QpdfError::Other("integer out of range".into()));
            }
            offsets.insert(num, total);
        }
        for (num, offset) in offsets {
            let og = (num, 0);
            let entry = *self.xref.entry(og).or_insert(XrefEntry::Unknown);
            if let XrefEntry::Compressed(stream_number, _) = entry {
                if stream_number == obj_stream_number {
                    // Seeking before the start of the buffer throws.
                    let Ok(offset) = usize::try_from(offset) else {
                        return Err(QpdfError::Other("attempt to seek before start".into()));
                    };
                    input.seek(offset);
                    let (oh, _) = {
                        let mut ctx = ParseCtx { doc: self, og: None };
                        parser::parse(&mut input, &mut ctx)?
                    };
                    self.update_cache(og, oh);
                }
            }
        }
        Ok(())
    }

    /// `fixDanglingReferences`: resolves every object of the cross-reference table.
    fn fix_dangling_references(&mut self) {
        if self.fixed_dangling {
            return;
        }
        if !self.resolve_xref_table() {
            self.resolve_xref_table();
        }
        self.fixed_dangling = true;
    }

    fn resolve_xref_table(&mut self) -> bool {
        let may_change = !self.reconstructed;
        let keys: Vec<ObjGen> = self.xref.keys().copied().collect();
        for og in keys {
            if !self.xref.contains_key(&og) {
                continue;
            }
            if self.is_unresolved(og) {
                self.resolve(og);
                if may_change && self.reconstructed {
                    return false;
                }
            }
        }
        true
    }

    /// `makeIndirectObject`: stores the object under the next free object number.
    pub fn make_indirect(&mut self, obj: Obj) -> Obj {
        self.fix_dangling_references();
        let max = self.cache.keys().next_back().map(|og| og.0).unwrap_or(0);
        let og = (max + 1, 0);
        self.cache.insert(og, Some(Rc::new(obj)));
        Obj::Ref(og.0, og.1)
    }

    // ------------------------------------------------------------------------------------------
    // locations and mutation
    // ------------------------------------------------------------------------------------------

    /// The object at a location, resolved.
    pub fn get(&mut self, loc: &Loc) -> Obj {
        match loc {
            Loc::Trailer => self.trailer(),
            Loc::Indirect(og) => self.deref(&Obj::Ref(og.0, og.1)),
            Loc::Key(parent, key) => match self.get(parent) {
                Obj::Dict(d) => match d.get(key) {
                    Some(v) => self.deref(v),
                    None => Obj::Null,
                },
                Obj::Stream(s) => match s.dict.get(key) {
                    Some(v) => self.deref(v),
                    None => Obj::Null,
                },
                _ => Obj::Null,
            },
            Loc::Index(parent, k) => match self.get(parent) {
                Obj::Array(a) => match a.get(*k) {
                    Some(v) => self.deref(v),
                    None => Obj::Null,
                },
                _ => Obj::Null,
            },
        }
    }

    /// The location of the item under the key of the object at the location: the indirect
    /// object that it refers to, or the item itself.
    pub fn child_key(&mut self, loc: &Loc, key: &[u8]) -> Loc {
        let raw = match self.raw(loc) {
            Some(Obj::Dict(d)) => d.get(key).cloned(),
            Some(Obj::Stream(s)) => s.dict.get(key).cloned(),
            _ => None,
        };
        match raw {
            Some(Obj::Ref(n, g)) => Loc::Indirect((n, g)),
            _ => Loc::Key(Box::new(loc.clone()), key.to_vec()),
        }
    }

    pub fn child_index(&mut self, loc: &Loc, k: usize) -> Loc {
        let raw = match self.raw(loc) {
            Some(Obj::Array(a)) => a.get(k).cloned(),
            _ => None,
        };
        match raw {
            Some(Obj::Ref(n, g)) => Loc::Indirect((n, g)),
            _ => Loc::Index(Box::new(loc.clone()), k),
        }
    }

    /// The object stored at the location without resolving it, if the location exists.
    fn raw(&mut self, loc: &Loc) -> Option<Obj> {
        match loc {
            Loc::Trailer => self.trailer.clone(),
            Loc::Indirect(og) => {
                self.resolve(*og);
                self.cache.get(og).cloned().flatten().map(|v| v.as_ref().clone())
            }
            Loc::Key(parent, key) => match self.raw(parent)? {
                Obj::Dict(d) => d.get(key).cloned(),
                Obj::Stream(s) => s.dict.get(key).cloned(),
                _ => None,
            },
            Loc::Index(parent, k) => match self.raw(parent)? {
                Obj::Array(a) => a.get(*k).cloned(),
                _ => None,
            },
        }
    }

    /// Applies a change to the object stored at the location.
    fn modify(&mut self, loc: &Loc, f: &mut dyn FnMut(&mut Obj)) {
        match loc {
            Loc::Trailer => {
                if let Some(t) = self.trailer.as_mut() {
                    f(t);
                }
            }
            Loc::Indirect(og) => {
                self.resolve(*og);
                if let Some(Some(value)) = self.cache.get_mut(og) {
                    f(Rc::make_mut(value));
                }
            }
            Loc::Key(parent, key) => {
                let key = key.clone();
                self.modify(parent, &mut |p: &mut Obj| {
                    let item = match p {
                        Obj::Dict(d) => d.get_mut(&key),
                        Obj::Stream(s) => s.dict.get_mut(&key),
                        _ => None,
                    };
                    if let Some(item) = item {
                        f(item);
                    }
                });
            }
            Loc::Index(parent, k) => {
                let k = *k;
                self.modify(parent, &mut |p: &mut Obj| {
                    if let Obj::Array(a) = p {
                        if let Some(item) = a.get_mut(k) {
                            f(item);
                        }
                    }
                });
            }
        }
    }

    /// `replaceKey` on the dictionary at the location.
    pub fn replace_key(&mut self, loc: &Loc, key: &str, value: Obj) {
        let key = key.as_bytes().to_vec();
        self.modify(loc, &mut |o: &mut Obj| {
            if let Obj::Dict(d) = o {
                d.insert(key.clone(), value.clone());
            }
        });
    }

    pub fn remove_key(&mut self, loc: &Loc, key: &str) {
        let key = key.as_bytes().to_vec();
        self.modify(loc, &mut |o: &mut Obj| {
            if let Obj::Dict(d) = o {
                d.remove(&key);
            }
        });
    }

    fn set_array_item(&mut self, loc: &Loc, k: usize, value: Obj) {
        self.modify(loc, &mut |o: &mut Obj| {
            if let Obj::Array(a) = o {
                if k < a.len() {
                    a[k] = value.clone();
                }
            }
        });
    }

    /// `hasKey`: the dictionary at the location has the key with a value that is not null.
    fn has_key(&mut self, loc: &Loc, key: &str) -> bool {
        match self.get(loc) {
            Obj::Dict(d) => match d.get(key.as_bytes()) {
                Some(v) => !matches!(self.deref(v), Obj::Null),
                None => false,
            },
            _ => false,
        }
    }

    /// `getKeys`: the keys whose value is not null.
    fn keys(&mut self, loc: &Loc) -> Vec<Vec<u8>> {
        match self.get(loc) {
            Obj::Dict(d) => {
                let mut keys = Vec::new();
                for (k, v) in d.iter() {
                    if !matches!(self.deref(v), Obj::Null) {
                        keys.push(k.clone());
                    }
                }
                keys
            }
            _ => Vec::new(),
        }
    }

    fn is_dict_of_type(&mut self, loc: &Loc, ty: &str) -> bool {
        match self.get(loc) {
            Obj::Dict(d) => self.dict_get(&d, "/Type").is_name(ty),
            _ => false,
        }
    }

    fn is_indirect(loc: &Loc) -> Option<ObjGen> {
        match loc {
            Loc::Indirect(og) => Some(*og),
            _ => None,
        }
    }

    // ------------------------------------------------------------------------------------------
    // pages
    // ------------------------------------------------------------------------------------------

    fn root_loc(&mut self) -> Loc {
        self.child_key(&Loc::Trailer, b"/Root")
    }

    /// `QPDF::getAllPages`.
    fn get_all_pages(&mut self) -> QResult<()> {
        if !self.all_pages.is_empty() {
            return Ok(());
        }
        let root = self.root_loc();
        if !matches!(self.get(&root), Obj::Dict(_)) {
            return Err(damaged("unable to find /Root dictionary"));
        }
        let mut pages = self.child_key(&root, b"/Pages");
        let mut seen: HashSet<ObjGen> = HashSet::new();
        let mut changed = false;
        loop {
            let value = self.get(&pages);
            if !matches!(value, Obj::Dict(_)) || !self.has_key(&pages, "/Parent") {
                break;
            }
            if let Some(og) = Self::is_indirect(&pages) {
                if !seen.insert(og) {
                    break;
                }
            }
            changed = true;
            pages = self.child_key(&pages, b"/Parent");
        }
        if changed {
            let value = match &pages {
                Loc::Indirect(og) => Obj::Ref(og.0, og.1),
                other => self.raw(other).unwrap_or(Obj::Null),
            };
            let root = self.root_loc();
            self.replace_key(&root, "/Pages", value);
            // A direct node is copied into the catalog.
            pages = self.child_key(&root, b"/Pages");
        }
        let mut visited: HashSet<ObjGen> = HashSet::new();
        let mut seen: HashSet<ObjGen> = HashSet::new();
        if self.has_key(&pages, "/Kids") {
            self.get_all_pages_internal(&pages, &mut visited, &mut seen, false, 0)?;
        }
        Ok(())
    }

    fn get_all_pages_internal(
        &mut self,
        cur: &Loc,
        visited: &mut HashSet<ObjGen>,
        seen: &mut HashSet<ObjGen>,
        media_box: bool,
        depth: usize,
    ) -> QResult<()> {
        // `QPDFObjGen::set::add` accepts a direct object every time.
        let fresh = match Self::is_indirect(cur) {
            Some(og) => visited.insert(og),
            None => true,
        };
        if !fresh || depth > 10000 {
            return Err(QpdfError::Other("Loop detected in /Pages structure (getAllPages)".into()));
        }
        if !self.is_dict_of_type(cur, "/Pages") {
            self.replace_key(cur, "/Type", Obj::name("/Pages"));
        }
        let mut media_box = media_box;
        if !media_box {
            let loc = self.child_key(cur, b"/MediaBox");
            let mb = self.get(&loc);
            media_box = self.is_rectangle(&mb);
        }
        let kids = self.child_key(cur, b"/Kids");
        let n = match self.get(&kids) {
            Obj::Array(a) => a.len(),
            _ => 0,
        };
        for i in 0..n {
            let mut kid = self.child_index(&kids, i);
            if self.has_key(&kid, "/Kids") {
                self.get_all_pages_internal(&kid, visited, seen, media_box, depth + 1)?;
            } else {
                if !media_box {
                    let loc = self.child_key(&kid, b"/MediaBox");
                    let mb = self.get(&loc);
                    if !self.is_rectangle(&mb) {
                        let letter = Obj::Array(vec![Obj::Int(0), Obj::Int(0), Obj::Int(612), Obj::Int(792)]);
                        self.replace_key(&kid, "/MediaBox", letter);
                    }
                }
                match Self::is_indirect(&kid) {
                    None => {
                        let value = self.raw(&kid).unwrap_or(Obj::Null);
                        let new = self.make_indirect(value);
                        self.set_array_item(&kids, i, new.clone());
                        if let Obj::Ref(nn, g) = new {
                            kid = Loc::Indirect((nn, g));
                        }
                    }
                    Some(og) => {
                        if !seen.insert(og) {
                            let value = self.get(&kid);
                            let new = self.make_indirect(value);
                            if let Obj::Ref(nn, g) = new {
                                seen.insert((nn, g));
                                kid = Loc::Indirect((nn, g));
                            }
                            self.set_array_item(&kids, i, new);
                        }
                    }
                }
                if !self.is_dict_of_type(&kid, "/Page") {
                    self.replace_key(&kid, "/Type", Obj::name("/Page"));
                }
                let value = match &kid {
                    Loc::Indirect(og) => Obj::Ref(og.0, og.1),
                    _ => Obj::Null,
                };
                self.all_pages.push(value);
            }
        }
        Ok(())
    }

    fn is_rectangle(&mut self, obj: &Obj) -> bool {
        match obj {
            Obj::Array(items) => {
                if items.len() < 4 {
                    return false;
                }
                for item in &items[..4] {
                    if !matches!(self.deref(item), Obj::Int(_) | Obj::Real(_)) {
                        return false;
                    }
                }
                items.len() == 4
            }
            _ => false,
        }
    }

    /// `QPDF::pushInheritedAttributesToPage`.
    fn push_inherited_attributes_to_page(&mut self) -> QResult<()> {
        if self.pushed_inherited {
            return Ok(());
        }
        self.get_all_pages()?;
        let root = self.root_loc();
        let pages = self.child_key(&root, b"/Pages");
        let mut ancestors: BTreeMap<Vec<u8>, Vec<Obj>> = BTreeMap::new();
        self.push_inherited_internal(&pages, &mut ancestors, 0)?;
        self.pushed_inherited = true;
        Ok(())
    }

    fn push_inherited_internal(
        &mut self,
        cur: &Loc,
        ancestors: &mut BTreeMap<Vec<u8>, Vec<Obj>>,
        depth: usize,
    ) -> QResult<()> {
        if depth > 10000 {
            return Err(QpdfError::Other("page tree too deep".into()));
        }
        let mut inheritable: Vec<Vec<u8>> = Vec::new();
        for key in self.keys(cur) {
            if matches!(key.as_slice(), b"/MediaBox" | b"/CropBox" | b"/Resources" | b"/Rotate") {
                inheritable.push(key.clone());
                let raw = match self.raw(cur) {
                    Some(Obj::Dict(d)) => d.get(&key).cloned().unwrap_or(Obj::Null),
                    _ => Obj::Null,
                };
                let mut oh = raw;
                if !matches!(oh, Obj::Ref(..)) && !oh.is_scalar() {
                    let new = self.make_indirect(oh);
                    let k = String::from_utf8_lossy(&key).into_owned();
                    self.replace_key(cur, &k, new.clone());
                    oh = new;
                }
                ancestors.entry(key.clone()).or_default().push(oh);
                let k = String::from_utf8_lossy(&key).into_owned();
                self.remove_key(cur, &k);
            }
        }
        let kids = self.child_key(cur, b"/Kids");
        let n = match self.get(&kids) {
            Obj::Array(a) => a.len(),
            _ => 0,
        };
        for i in 0..n {
            let kid = self.child_index(&kids, i);
            if self.is_dict_of_type(&kid, "/Pages") {
                self.push_inherited_internal(&kid, ancestors, depth + 1)?;
            } else {
                let entries: Vec<(Vec<u8>, Obj)> =
                    ancestors.iter().map(|(k, v)| (k.clone(), v.last().unwrap().clone())).collect();
                for (key, value) in entries {
                    let k = String::from_utf8_lossy(&key).into_owned();
                    if !self.has_key(&kid, &k) {
                        self.replace_key(&kid, &k, value);
                    }
                }
            }
        }
        for key in inheritable {
            if let Some(stack) = ancestors.get_mut(&key) {
                stack.pop();
                if stack.is_empty() {
                    ancestors.remove(&key);
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------------
    // encryption
    // ------------------------------------------------------------------------------------------

    fn initialize_encryption(&mut self, password: &[u8]) -> QResult<()> {
        let trailer = match self.trailer() {
            Obj::Dict(d) => d,
            _ => Dict::new(),
        };
        // hasKey resolves the dictionary before the document counts as encrypted.
        let encrypt = self.dict_get(&trailer, "/Encrypt");
        if matches!(encrypt, Obj::Null) {
            return Ok(());
        }
        self.encrypted = true;
        let mut id1 = Vec::new();
        if let Obj::Array(items) = self.dict_get(&trailer, "/ID") {
            if items.len() == 2 {
                if let Obj::Str(s) = self.deref(&items[0]) {
                    id1 = s;
                }
            }
        }
        let Obj::Dict(ed) = encrypt else {
            return Err(damaged("/Encrypt in trailer dictionary is not a dictionary"));
        };
        if !self.dict_get(&ed, "/Filter").is_name("/Standard") {
            return Err(QpdfError::Unsupported("unsupported encryption filter".into()));
        }
        let v = self.dict_get(&ed, "/V");
        let r = self.dict_get(&ed, "/R");
        let o = self.dict_get(&ed, "/O");
        let u = self.dict_get(&ed, "/U");
        let p = self.dict_get(&ed, "/P");
        let (Obj::Int(v), Obj::Int(r), Obj::Str(mut o), Obj::Str(mut u), Obj::Int(p)) = (v, r, o, u, p) else {
            return Err(damaged("some encryption dictionary parameters are missing or the wrong type"));
        };
        let v = clamp_int(v) as i64;
        let r = clamp_int(r) as i64;
        let p = p as i32;
        if !((2..=6).contains(&r) && matches!(v, 1 | 2 | 4 | 5)) {
            return Err(QpdfError::Unsupported(format!(
                "Unsupported /R or /V in encryption dictionary; R = {} (max 6), V = {} (max 5)",
                r, v
            )));
        }
        let (mut oe, mut ue) = (Vec::new(), Vec::new());
        if v < 5 {
            pad_short(&mut o, 32);
            pad_short(&mut u, 32);
            if o.len() != 32 || u.len() != 32 {
                return Err(damaged("incorrect length for /O and/or /U in encryption dictionary"));
            }
        } else {
            // /Perms must be a string; qpdf only warns if it does not match.
            let (Obj::Str(a), Obj::Str(b), Obj::Str(_)) =
                (self.dict_get(&ed, "/OE"), self.dict_get(&ed, "/UE"), self.dict_get(&ed, "/Perms"))
            else {
                return Err(damaged("some V=5 encryption dictionary parameters are missing or the wrong type"));
            };
            oe = a;
            ue = b;
            pad_short(&mut o, 48);
            pad_short(&mut u, 48);
            pad_short(&mut oe, 32);
            pad_short(&mut ue, 32);
        }
        let mut length: i64 = match v {
            0 | 1 => 40,
            4 => 128,
            5 => 256,
            _ => match self.dict_get(&ed, "/Length") {
                Obj::Int(l) => {
                    let l = clamp_int(l) as i64;
                    if l % 8 != 0 || l < 40 || l > 128 {
                        0
                    } else {
                        l
                    }
                }
                _ => 0,
            },
        };
        if length == 0 {
            length = 128;
        }
        let mut encrypt_metadata = true;
        if v >= 4 {
            if let Obj::Bool(b) = self.dict_get(&ed, "/EncryptMetadata") {
                encrypt_metadata = b;
            }
        }
        let mut crypt_filters = BTreeMap::new();
        let mut cf_stream = Method::None;
        let mut cf_string = Method::None;
        if v == 4 || v == 5 {
            let cf = self.dict_get(&ed, "/CF");
            if let Obj::Dict(cfd) = &cf {
                let entries: Vec<(Vec<u8>, Obj)> = cfd.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                for (name, value) in entries {
                    let value = self.deref(&value);
                    if matches!(value, Obj::Null) {
                        continue;
                    }
                    if let Obj::Dict(cdict) = value {
                        let mut method = Method::None;
                        if let Obj::Name(m) = self.dict_get(&cdict, "/CFM") {
                            method = match m.as_slice() {
                                b"/V2" => Method::Rc4,
                                b"/AESV2" => Method::Aes,
                                b"/AESV3" => Method::AesV3,
                                _ => Method::Unknown,
                            };
                        }
                        crypt_filters.insert(name, method);
                    }
                }
            }
            let stmf = self.dict_get(&ed, "/StmF");
            let strf = self.dict_get(&ed, "/StrF");
            cf_stream = interpret_cf(&crypt_filters, &stmf);
            cf_string = interpret_cf(&crypt_filters, &strf);
        }
        let length_bytes = (length / 8) as usize;
        let params = crypt::V4Params { r, length: length_bytes, o: &o, u: &u, p, id1: &id1, encrypt_metadata };
        let key;
        if v < 5 {
            let owner_user = crypt::user_password_from_owner(password, &params);
            let owner_matched = check_user_v4(&owner_user, &params);
            let user_matched = if owner_matched { true } else { check_user_v4(password, &params) };
            if !(owner_matched || user_matched) {
                return Err(QpdfError::Password);
            }
            let user_password = if owner_matched { owner_user } else { password.to_vec() };
            key = crypt::compute_key_v4(&user_password, &params);
        } else {
            let pw = &password[..password.len().min(127)];
            let owner_matched = crypt::hash_v5(r, pw, &o[32..40], &u[..48]) == o[..32];
            let user_matched = !owner_matched && crypt::hash_v5(r, pw, &u[32..40], b"") == u[..32];
            if !(owner_matched || user_matched) {
                return Err(QpdfError::Password);
            }
            let (salt, udata, encrypted_key): (&[u8], &[u8], &[u8]) = if owner_matched {
                (&o[40..48], &u[..48], &oe[..32])
            } else {
                (&u[40..48], b"", &ue[..32])
            };
            let intermediate = crypt::hash_v5(r, pw, salt, udata);
            let aes = crypt::Aes::new(&intermediate);
            key = aes.cbc_decrypt(&[0u8; 16], encrypted_key);
        }
        self.enc = Some(Encryption { v, encrypt_metadata, key, crypt_filters, cf_stream, cf_string });
        Ok(())
    }

    /// `QPDF::decryptString`.
    fn decrypt_string(&mut self, value: Vec<u8>, og: ObjGen) -> Vec<u8> {
        let Some(enc) = self.enc.as_mut() else {
            // Strings read before the key is known (with the document already marked as
            // encrypted) are decrypted with the empty key.
            return rc4_or_aes(&object_key_for(&[], 0, og, false), false, value);
        };
        let mut use_aes = false;
        if enc.v >= 4 {
            match enc.cf_string {
                Method::None => return value,
                Method::Aes | Method::AesV3 => use_aes = true,
                Method::Rc4 => {}
                Method::Unknown => {
                    enc.cf_string = Method::Aes;
                    use_aes = true;
                }
            }
        }
        let key = object_key_for(&enc.key, enc.v, og, use_aes);
        rc4_or_aes(&key, use_aes, value)
    }

    /// The raw data of a stream, decrypted: `QPDF::pipeStreamData` without filters.
    fn raw_stream_data(&mut self, stream: &Stream) -> QResult<Vec<u8>> {
        let data = self.input.data();
        let end = stream.offset.saturating_add(stream.length);
        if end > data.len() || stream.offset > data.len() {
            return Err(damaged("unexpected EOF reading stream data"));
        }
        let raw = data[stream.offset..end].to_vec();
        if !self.encrypted {
            return Ok(raw);
        }
        let ty = match self.dict_get(&stream.dict, "/Type") {
            Obj::Name(n) => n,
            _ => Vec::new(),
        };
        if ty == b"/XRef" {
            return Ok(raw);
        }
        let Some(v) = self.enc.as_ref().map(|e| e.v) else {
            return Ok(raw);
        };
        let mut use_aes = false;
        if v >= 4 {
            let mut method = Method::Unknown;
            let filter = self.dict_get(&stream.dict, "/Filter");
            let has_crypt = match &filter {
                Obj::Name(n) => n == b"/Crypt",
                Obj::Array(items) => {
                    let mut found = false;
                    for item in items.clone() {
                        if self.deref(&item).is_name("/Crypt") {
                            found = true;
                            break;
                        }
                    }
                    found
                }
                _ => false,
            };
            if has_crypt {
                let parms = self.dict_get(&stream.dict, "/DecodeParms");
                match &parms {
                    Obj::Dict(pd) => {
                        if self.dict_get(pd, "/Type").is_name("/CryptFilterDecodeParms") {
                            let name = self.dict_get(pd, "/Name");
                            let filters = &self.enc.as_ref().unwrap().crypt_filters;
                            method = interpret_cf(filters, &name);
                        }
                    }
                    Obj::Array(decode) => {
                        if let Obj::Array(fitems) = &filter {
                            if fitems.len() == decode.len() {
                                for i in 0..fitems.len() {
                                    if self.deref(&fitems[i]).is_name("/Crypt") {
                                        if let Obj::Dict(cp) = self.deref(&decode[i]) {
                                            let name = self.dict_get(&cp, "/Name");
                                            if matches!(name, Obj::Name(_)) {
                                                let filters = &self.enc.as_ref().unwrap().crypt_filters;
                                                method = interpret_cf(filters, &name);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            let enc = self.enc.as_mut().unwrap();
            if method == Method::Unknown {
                if !enc.encrypt_metadata && ty == b"/Metadata" {
                    method = Method::None;
                } else {
                    method = enc.cf_stream;
                }
            }
            match method {
                Method::None => return Ok(raw),
                Method::Aes | Method::AesV3 => use_aes = true,
                Method::Rc4 => {}
                Method::Unknown => {
                    enc.cf_stream = Method::Aes;
                    use_aes = true;
                }
            }
        }
        let enc = self.enc.as_ref().unwrap();
        let key = object_key_for(&enc.key, enc.v, stream.og, use_aes);
        Ok(rc4_or_aes(&key, use_aes, raw))
    }

    /// `QPDF_Stream::getStreamData` at the given decode level; an error if the stream cannot
    /// be decoded at this level or decoding fails.
    pub fn stream_data(&mut self, stream: &Stream, level: DecodeLevel) -> QResult<Vec<u8>> {
        let filters = if level == DecodeLevel::None { Some(Vec::new()) } else { self.filterable(stream, level) };
        let Some(filters) = filters else {
            return Err(QpdfError::Unsupported("getStreamData called on unfilterable stream".into()));
        };
        let mut data = match self.raw_stream_data(stream) {
            Ok(d) => d,
            Err(_) => {
                return Err(QpdfError::Unsupported(if level == DecodeLevel::None {
                    "error getting raw stream data".into()
                } else {
                    "getStreamData called on unfilterable stream".into()
                }))
            }
        };
        for filter in filters {
            let result = match filter {
                Filter::Crypt => Ok(data),
                Filter::Flate(pred) => filters::flate(&data).and_then(|d| pred.apply(d)),
                Filter::Lzw(early, pred) => filters::lzw(&data, early).and_then(|d| pred.apply(d)),
                Filter::A85 => filters::ascii85(&data),
                Filter::AHx => filters::ascii_hex(&data),
                Filter::RunLength => Ok(run_length(&data)),
            };
            data = result.map_err(|_| QpdfError::Unsupported("getStreamData called on unfilterable stream".into()))?;
        }
        Ok(data)
    }

    /// `QPDF_Stream::filterable` together with the decode level check: the filters to apply,
    /// or `None` if the stream is not decoded at this level.
    fn filterable(&mut self, stream: &Stream, level: DecodeLevel) -> Option<Vec<Filter>> {
        let filter_obj = self.dict_get(&stream.dict, "/Filter");
        let mut names: Vec<Vec<u8>> = Vec::new();
        match &filter_obj {
            Obj::Null => {}
            Obj::Name(n) => names.push(n.clone()),
            Obj::Array(items) => {
                let mut ok = true;
                for item in items.clone() {
                    match self.deref(&item) {
                        Obj::Name(n) => names.push(n),
                        _ => ok = false,
                    }
                }
                if !ok {
                    return None;
                }
            }
            _ => return None,
        }
        let mut kinds = Vec::new();
        for name in &names {
            let full: &[u8] = match name.as_slice() {
                b"/AHx" => b"/ASCIIHexDecode",
                b"/A85" => b"/ASCII85Decode",
                b"/LZW" => b"/LZWDecode",
                b"/Fl" => b"/FlateDecode",
                b"/RL" => b"/RunLengthDecode",
                b"/CCF" => b"/CCITTFaxDecode",
                b"/DCT" => b"/DCTDecode",
                other => other,
            };
            let kind = match full {
                b"/Crypt" => 0,
                b"/FlateDecode" => 1,
                b"/LZWDecode" => 2,
                b"/RunLengthDecode" => 3,
                b"/DCTDecode" => 4,
                b"/ASCII85Decode" => 5,
                b"/ASCIIHexDecode" => 6,
                _ => return None,
            };
            kinds.push(kind);
        }
        let mut decode_obj = self.dict_get(&stream.dict, "/DecodeParms");
        if matches!(&decode_obj, Obj::Array(a) if a.is_empty()) {
            decode_obj = Obj::Null;
        }
        let parms: Vec<Obj> = match &decode_obj {
            Obj::Array(items) => items.clone(),
            other => vec![other.clone(); kinds.len()],
        };
        if !kinds.is_empty() && parms.len() != kinds.len() {
            return None;
        }
        let mut filters = Vec::new();
        let mut specialized = false;
        let mut lossy = false;
        for (kind, parm) in kinds.iter().zip(parms.iter()) {
            let parm = self.deref(parm);
            let filter = match kind {
                0 => {
                    if let Obj::Dict(d) = &parm {
                        let keys = self.keys_of(d);
                        let has_type = !matches!(self.dict_get(d, "/Type"), Obj::Null);
                        let typed = self.dict_get(d, "/Type").is_name("/CryptFilterDecodeParms");
                        for key in keys {
                            if !((key == b"/Type" || key == b"/Name") && (!has_type || typed)) {
                                return None;
                            }
                        }
                    }
                    Filter::Crypt
                }
                1 | 2 => {
                    let lzw = *kind == 2;
                    let mut pred = Predictor { predictor: 1, columns: 1, colors: 1, bits: 8 };
                    let mut early = true;
                    let mut ok = true;
                    if let Obj::Dict(d) = &parm {
                        let keys = self.keys_of(d);
                        for key in keys {
                            let value = self.dict_get(d, &String::from_utf8_lossy(&key));
                            match key.as_slice() {
                                b"/Predictor" => match value {
                                    Obj::Int(v) => {
                                        pred.predictor = clamp_int(v) as i64;
                                        if !(pred.predictor == 1 || pred.predictor == 2 || (10..=15).contains(&pred.predictor)) {
                                            ok = false;
                                        }
                                    }
                                    _ => ok = false,
                                },
                                b"/Columns" | b"/Colors" | b"/BitsPerComponent" => match value {
                                    Obj::Int(v) => {
                                        let v = clamp_int(v) as i64;
                                        match key.as_slice() {
                                            b"/Columns" => pred.columns = v,
                                            b"/Colors" => pred.colors = v,
                                            _ => pred.bits = v,
                                        }
                                    }
                                    _ => ok = false,
                                },
                                b"/EarlyChange" if lzw => match value {
                                    Obj::Int(v) => {
                                        let v = clamp_int(v);
                                        early = v == 1;
                                        if !(v == 0 || v == 1) {
                                            ok = false;
                                        }
                                    }
                                    _ => ok = false,
                                },
                                _ => {}
                            }
                        }
                    }
                    if pred.predictor > 1 && pred.columns == 0 {
                        ok = false;
                    }
                    if !ok {
                        return None;
                    }
                    if lzw {
                        Filter::Lzw(early, pred)
                    } else {
                        Filter::Flate(pred)
                    }
                }
                3 => {
                    if !matches!(parm, Obj::Null) {
                        return None;
                    }
                    specialized = true;
                    Filter::RunLength
                }
                4 => {
                    if !matches!(parm, Obj::Null) {
                        return None;
                    }
                    specialized = true;
                    lossy = true;
                    Filter::Crypt
                }
                5 => {
                    if !matches!(parm, Obj::Null) {
                        return None;
                    }
                    Filter::A85
                }
                _ => {
                    if !matches!(parm, Obj::Null) {
                        return None;
                    }
                    Filter::AHx
                }
            };
            filters.push(filter);
        }
        if lossy {
            return None;
        }
        if level < DecodeLevel::Specialized && specialized {
            return None;
        }
        Some(filters)
    }

    fn keys_of(&mut self, d: &Dict) -> Vec<Vec<u8>> {
        let mut keys = Vec::new();
        for (k, v) in d.iter() {
            if !matches!(self.deref(v), Obj::Null) {
                keys.push(k.clone());
            }
        }
        keys
    }
}

#[derive(Clone, Copy, Debug)]
struct Predictor {
    predictor: i64,
    columns: i64,
    colors: i64,
    bits: i64,
}

impl Predictor {
    fn apply(&self, data: Vec<u8>) -> filters::FilterResult {
        if (10..=15).contains(&self.predictor) {
            filters::png(&data, self.columns, self.colors, self.bits)
        } else if self.predictor == 2 {
            filters::tiff(&data, self.columns, self.colors, self.bits)
        } else {
            Ok(data)
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Filter {
    Crypt,
    Flate(Predictor),
    Lzw(bool, Predictor),
    A85,
    AHx,
    RunLength,
}

/// `Pl_RunLength` in decode mode.
fn run_length(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let length = data[i];
        i += 1;
        if length == 128 {
            break;
        } else if length < 128 {
            let n = length as usize + 1;
            let end = (i + n).min(data.len());
            out.extend_from_slice(&data[i..end]);
            i += n;
        } else {
            if i >= data.len() {
                break;
            }
            let n = 257 - length as usize;
            out.extend(std::iter::repeat(data[i]).take(n));
            i += 1;
        }
    }
    out
}

fn interpret_cf(filters: &BTreeMap<Vec<u8>, Method>, cf: &Obj) -> Method {
    match cf {
        Obj::Name(n) => match filters.get(n) {
            Some(m) => *m,
            None if n == b"/Identity" => Method::None,
            None => Method::Unknown,
        },
        _ => Method::None,
    }
}

fn check_user_v4(password: &[u8], params: &crypt::V4Params) -> bool {
    let key = crypt::compute_key_v4(password, params);
    let u = crypt::compute_u_v4(&key, params);
    let n = if params.r >= 3 { 16 } else { 32 };
    params.u[..n] == u[..n]
}

fn object_key_for(file_key: &[u8], v: i64, og: ObjGen, use_aes: bool) -> Vec<u8> {
    if v >= 5 {
        return file_key.to_vec();
    }
    crypt::object_key(file_key, og.0 as i64, og.1 as i64, use_aes)
}

/// Decrypts with RC4 or with AES in CBC mode as `Pl_AES_PDF` does: the first block is the IV,
/// a partial last block is padded with zeros, and valid padding is removed from the last block.
fn rc4_or_aes(key: &[u8], use_aes: bool, data: Vec<u8>) -> Vec<u8> {
    if !use_aes {
        return crypt::rc4(key, &data);
    }
    if data.len() <= 16 {
        return Vec::new();
    }
    let iv: [u8; 16] = data[..16].try_into().unwrap();
    let aes = crypt::Aes::new(key);
    let mut out = aes.cbc_decrypt(&iv, &data[16..]);
    let last = *out.last().unwrap() as usize;
    if last <= 16 {
        let n = out.len();
        if (1..=last).all(|i| out[n - i] == last as u8) {
            out.truncate(n - last);
        }
    }
    out
}

fn pad_short(value: &mut Vec<u8>, length: usize) {
    if value.len() < length {
        value.resize(length, 0);
    }
}

/// `isspace` of the C locale.
fn is_c_space(ch: u8) -> bool {
    matches!(ch, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `getIntValueAsInt`: the value clamped to the range of `int`.
fn clamp_int(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn clamp_to_int_checked(v: i64) -> QResult<i64> {
    if v < i32::MIN as i64 || v > i32::MAX as i64 {
        return Err(QpdfError::Other("integer out of range".into()));
    }
    Ok(v)
}

/// `QUtil::string_to_int`: an error if the value does not fit.
fn string_to_int(text: &[u8]) -> QResult<i32> {
    let v = string_to_ll(text).ok_or_else(|| QpdfError::Other("integer overflow".into()))?;
    i32::try_from(v).map_err(|_| QpdfError::Other("integer out of range".into()))
}

/// `QPDF::validatePDFVersion` on the text after `%PDF-`.
fn validate_pdf_version(p: &[u8]) -> Option<String> {
    let mut i = 0;
    let mut version = String::new();
    if i < p.len() && p[i].is_ascii_digit() {
        while i < p.len() && p[i].is_ascii_digit() {
            version.push(p[i] as char);
            i += 1;
        }
        if i + 1 < p.len() && p[i] == b'.' && p[i + 1].is_ascii_digit() {
            version.push('.');
            i += 1;
            while i < p.len() && p[i].is_ascii_digit() {
                version.push(p[i] as char);
                i += 1;
            }
            return Some(version);
        }
    }
    None
}

/// `QPDF::parse_xrefFirst`.
fn parse_xref_first(line: &[u8]) -> QResult<Option<(i32, i32, usize)>> {
    let at = |i: usize| line.get(i).copied().unwrap_or(0);
    let mut p = 0;
    while is_space(at(p)) {
        p += 1;
    }
    if !at(p).is_ascii_digit() {
        return Ok(None);
    }
    let s1 = p;
    while at(p).is_ascii_digit() {
        p += 1;
    }
    let obj_str = &line[s1..p];
    if !is_space(at(p)) {
        return Ok(None);
    }
    while is_space(at(p)) {
        p += 1;
    }
    if !at(p).is_ascii_digit() {
        return Ok(None);
    }
    let s2 = p;
    while at(p).is_ascii_digit() {
        p += 1;
    }
    let num_str = &line[s2..p];
    while is_space(at(p)) {
        p += 1;
    }
    Ok(Some((string_to_int(obj_str)?, string_to_int(num_str)?, p)))
}

/// `QPDF::parse_xrefEntry`.
fn parse_xref_entry(line: &[u8]) -> QResult<Option<(i64, i32, u8)>> {
    let at = |i: usize| line.get(i).copied().unwrap_or(0);
    let mut p = 0;
    while is_space(at(p)) {
        p += 1;
    }
    if !at(p).is_ascii_digit() {
        return Ok(None);
    }
    let s1 = p;
    while at(p).is_ascii_digit() {
        p += 1;
    }
    let f1_str = &line[s1..p];
    if !is_space(at(p)) {
        return Ok(None);
    }
    while is_space(at(p)) {
        p += 1;
    }
    if !at(p).is_ascii_digit() {
        return Ok(None);
    }
    let s2 = p;
    while at(p).is_ascii_digit() {
        p += 1;
    }
    let f2_str = &line[s2..p];
    if !is_space(at(p)) {
        return Ok(None);
    }
    while is_space(at(p)) {
        p += 1;
    }
    let kind = at(p);
    if kind != b'f' && kind != b'n' {
        return Ok(None);
    }
    let f1 = string_to_ll(f1_str).ok_or_else(|| QpdfError::Other("integer overflow".into()))?;
    let f2 = string_to_int(f2_str)?;
    Ok(Some((f1, f2, kind)))
}
