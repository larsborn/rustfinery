//! `pdf_document` of MuPDF: loading the cross-reference sections, the repair of a damaged
//! file, objects and object streams, and the data of streams.

use std::collections::HashMap;
use std::rc::Rc;

use super::crypt::Crypt;
use super::object::{MDict, MObj};
use super::parse::{self, is_white, lex, Cursor, LexBuf, SyntaxError, Tok};
use crate::pdf::qpdf::filters;

/// An error of MuPDF (`fz_throw`).
#[derive(Debug, Clone)]
pub struct MuError(pub String);

impl From<SyntaxError> for MuError {
    fn from(e: SyntaxError) -> MuError {
        MuError(e.0)
    }
}

pub type MResult<T> = Result<T, MuError>;

pub fn fail<T>(m: impl Into<String>) -> MResult<T> {
    Err(MuError(m.into()))
}

const MAX_OBJECT_NUMBER: i64 = 8388607;

#[derive(Clone, Debug, Default)]
pub struct Entry {
    /// 0, `f`, `n` or `o`.
    pub kind: u8,
    pub ofs: i64,
    pub gen: i32,
    pub num: i32,
    pub stm_ofs: usize,
    pub obj: Option<MObj>,
}

#[derive(Clone, Debug, Default)]
pub struct Section {
    pub entries: HashMap<i32, Entry>,
    pub num_objects: i32,
    pub trailer: Option<MObj>,
    /// The trailer is the dictionary of a cross-reference stream, an object of the file.
    pub from_stream: bool,
}

pub struct Document {
    pub data: Rc<Vec<u8>>,
    pub version: i32,
    pub bias: usize,
    pub startxref: i64,
    pub sections: Vec<Section>,
    pub repair_attempted: bool,
    pub crypt: Option<Crypt>,
    pub last_xref_was_old_style: bool,
    /// An object of the file was changed outside of a save, so MuPDF has started an
    /// incremental section with a copy of the trailer.
    pub incremental: bool,
    /// Objects whose stream data was loaded from an object stream marker.
    loading_objstm: Vec<i32>,
}

impl Document {
    /// `pdf_open_document` on a buffer: `pdf_init_document`.
    pub fn open(data: &[u8]) -> MResult<Document> {
        let mut doc = Document {
            data: Rc::new(data.to_vec()),
            version: 0,
            bias: 0,
            startxref: 0,
            sections: Vec::new(),
            repair_attempted: false,
            crypt: None,
            last_xref_was_old_style: false,
            incremental: false,
            loading_objstm: Vec::new(),
        };
        let repaired = match doc.load_version().and_then(|_| doc.load_xref()) {
            Ok(()) => false,
            Err(_) => {
                doc.sections.clear();
                true
            }
        };
        if repaired {
            doc.repair_xref(true)?;
        } else {
            doc.id_and_password()?;
        }
        Ok(doc)
    }

    fn load_version(&mut self) -> MResult<()> {
        let n = self.data.len().min(1024);
        if n < 5 {
            return fail("cannot find version marker");
        }
        let buf = &self.data[..n];
        let mut found = None;
        // The last byte of the buffer is overwritten with a NUL.
        for i in 0..n - 5 {
            if &buf[i..i + 5] == b"%PDF-" || &buf[i..i + 5] == b"%FDF-" {
                found = Some(i);
                break;
            }
        }
        let Some(i) = found else {
            return fail("cannot find version marker");
        };
        let mut text = buf[i + 5..].to_vec();
        if !text.is_empty() && i + 5 + text.len() == n {
            let k = text.len() - 1;
            text[k] = 0;
        }
        if let Some(nul) = text.iter().position(|b| *b == 0) {
            text.truncate(nul);
        }
        self.version = (10.0 * (parse::fz_atof(&text) + 0.05f32)) as i32;
        if i != 0 {
            self.bias = i;
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------------
    // cross-reference sections
    // ------------------------------------------------------------------------------------------

    pub fn xref_len(&self) -> i32 {
        self.sections.iter().map(|s| s.num_objects).max().unwrap_or(0)
    }

    pub fn trailer(&self) -> MObj {
        self.sections.first().and_then(|s| s.trailer.clone()).unwrap_or(MObj::Null)
    }

    pub fn trailer_mut(&mut self) -> Option<&mut MDict> {
        match self.sections.first_mut().and_then(|s| s.trailer.as_mut()) {
            Some(MObj::Dict(d)) => Some(d),
            _ => None,
        }
    }

    /// The section and entry that `pdf_get_xref_entry` finds for an object number.
    fn entry_index(&self, num: i32) -> Option<usize> {
        for (j, section) in self.sections.iter().enumerate() {
            if num < section.num_objects {
                if let Some(e) = section.entries.get(&num) {
                    if e.kind != 0 {
                        return Some(j);
                    }
                }
            }
        }
        None
    }

    pub fn entry(&self, num: i32) -> Option<&Entry> {
        self.entry_index(num).and_then(|j| self.sections[j].entries.get(&num))
    }

    pub fn entry_mut(&mut self, num: i32) -> Option<&mut Entry> {
        let j = self.entry_index(num)?;
        self.sections[j].entries.get_mut(&num)
    }

    fn populating(&mut self, num: i32) -> &mut Entry {
        let section = self.sections.last_mut().unwrap();
        if section.num_objects <= num {
            section.num_objects = num + 1;
        }
        section.entries.entry(num).or_default()
    }

    fn read_start_xref(&mut self) -> MResult<()> {
        let size = self.data.len();
        let t = size.saturating_sub(1024);
        let buf = &self.data[t..];
        let n = buf.len();
        if n < 9 {
            return fail("cannot find startxref");
        }
        let mut i = n - 9;
        loop {
            if &buf[i..i + 9] == b"startxref" {
                let mut k = i + 9;
                while k < n && is_white(buf[k]) {
                    k += 1;
                }
                let mut value: i64 = 0;
                while k < n && buf[k].is_ascii_digit() {
                    if value >= i64::MAX / 10 {
                        return fail("startxref too large");
                    }
                    value = value * 10 + (buf[k] - b'0') as i64;
                    k += 1;
                }
                if value != 0 {
                    self.startxref = value;
                    return Ok(());
                }
                break;
            }
            if i == 0 {
                break;
            }
            i -= 1;
        }
        fail("cannot find startxref")
    }

    fn load_xref(&mut self) -> MResult<()> {
        self.read_start_xref()?;
        self.read_xref_sections(self.startxref)?;
        if self.xref_len() == 0 {
            return fail("found xref was empty");
        }
        match self.entry_index(0) {
            None => {
                let e = self.sections[0].entries.entry(0).or_default();
                e.kind = b'f';
                e.gen = 65535;
                e.num = 0;
                if self.sections[0].num_objects < 1 {
                    self.sections[0].num_objects = 1;
                }
            }
            Some(_) => {}
        }
        // check_xref_entry_offsets
        let xref_len = self.xref_len();
        let file_size = self.data.len() as i64;
        for j in 0..self.sections.len() {
            let nums: Vec<i32> = self.sections[j].entries.keys().copied().collect();
            for num in nums {
                let e = self.sections[j].entries.get(&num).unwrap().clone();
                if e.kind == b'n' {
                    if e.ofs == 0 {
                        self.sections[j].entries.get_mut(&num).unwrap().kind = b'f';
                    } else if e.ofs <= 0 || e.ofs >= file_size {
                        return fail("object offset out of range");
                    }
                } else if e.kind == b'o' {
                    let ofs = e.ofs;
                    let ok = ofs > 0 && ofs < xref_len as i64 && self.entry(ofs as i32).map(|x| x.kind) == Some(b'n');
                    if !ok {
                        return fail("invalid reference to an objstm that does not exist");
                    }
                }
            }
        }
        Ok(())
    }

    fn read_xref_sections(&mut self, ofs: i64) -> MResult<()> {
        let mut offsets: Vec<i64> = Vec::new();
        let mut ofs = ofs;
        let populated_before = self.sections.len();
        let result: MResult<()> = (|| {
            while ofs != 0 {
                if offsets.contains(&ofs) {
                    break;
                }
                offsets.push(ofs);
                self.sections.push(Section::default());
                ofs = self.read_xref_section(ofs)?;
            }
            let size = match self.trailer().as_dict().and_then(|d| d.get("Size").cloned()) {
                Some(v) => self.resolve(&v).to_int(),
                None => 0,
            };
            let xref_len = self.xref_len() as i64;
            if xref_len > size {
                if xref_len == size + 1 {
                    if let Some(t) = self.trailer_mut() {
                        t.put(b"Size", MObj::Int(size + 1));
                    }
                } else {
                    return fail("incorrect number of xref entries in trailer, repairing");
                }
            }
            Ok(())
        })();
        if result.is_err() && self.sections.len() > populated_before {
            self.sections.pop();
        }
        result
    }

    fn read_xref_section(&mut self, ofs: i64) -> MResult<i64> {
        let trailer = self.read_xref(ofs)?;
        let from_stream = !self.last_xref_was_old_style;
        let section = self.sections.last_mut().unwrap();
        section.trailer = Some(trailer.clone());
        section.from_stream = from_stream;
        let tdict = trailer.as_dict().cloned().unwrap_or_default();
        let xrefstm = match tdict.get("XRefStm") {
            Some(v) => self.resolve(v).to_int64(),
            None => 0,
        };
        if xrefstm != 0 {
            if xrefstm < 0 {
                return fail("negative xref stream offset");
            }
            self.read_xref(xrefstm)?;
        }
        let mut prevofs = 0;
        if let Some(MObj::Int(v)) = tdict.get("Prev") {
            prevofs = *v;
            if prevofs <= 0 {
                return fail("invalid offset for previous xref section");
            }
        }
        Ok(prevofs)
    }

    fn read_xref(&mut self, ofs: i64) -> MResult<MObj> {
        let start = (self.bias as i64).saturating_add(ofs);
        let data = self.data.clone();
        let mut f = Cursor::new(&data, usize::try_from(start).unwrap_or(usize::MAX).min(data.len()));
        while let Some(c) = f.peek() {
            if is_white(c) {
                f.read_byte();
            } else {
                break;
            }
        }
        match f.peek() {
            Some(b'x') => self.read_old_xref(&mut f),
            Some(c) if c.is_ascii_digit() => self.read_new_xref(&mut f),
            _ => fail("cannot recognize xref format"),
        }
    }

    fn skip_space(f: &mut Cursor) {
        while let Some(c) = f.peek() {
            if c > 32 {
                return;
            }
            f.read_byte();
        }
    }

    fn skip_string(f: &mut Cursor, s: &[u8]) -> bool {
        for &ch in s {
            match f.peek() {
                Some(c) if c == ch => {
                    f.read_byte();
                }
                _ => return false,
            }
        }
        true
    }

    fn read_line(f: &mut Cursor) -> Vec<u8> {
        let mut line = Vec::new();
        while let Some(c) = f.read_byte() {
            if c == b'\n' {
                break;
            }
            if c == b'\r' {
                if f.peek() == Some(b'\n') {
                    f.read_byte();
                }
                break;
            }
            line.push(c);
        }
        line
    }

    /// `fz_strsep(&s, " ")` twice and `fz_atoi`: the two numbers of a subsection line and the
    /// rest of the line after the second separator, if any.
    fn subsection_numbers(line: &[u8]) -> (i64, Option<i64>, Option<Vec<u8>>) {
        let atoi = |s: &[u8]| -> i64 {
            let text = String::from_utf8_lossy(s);
            let t = text.trim_start();
            let mut end = 0;
            let b = t.as_bytes();
            if end < b.len() && (b[end] == b'-' || b[end] == b'+') {
                end += 1;
            }
            while end < b.len() && b[end].is_ascii_digit() {
                end += 1;
            }
            t[..end].parse::<i64>().unwrap_or(0) as i32 as i64
        };
        let mut parts = line.splitn(2, |b| *b == b' ');
        let first = parts.next().unwrap_or(&[]);
        let rest = parts.next();
        let Some(rest) = rest else {
            return (atoi(first), None, None);
        };
        let mut parts2 = rest.splitn(2, |b| *b == b' ');
        let second = parts2.next().unwrap_or(&[]);
        let tail = parts2.next().map(|t| t.to_vec());
        (atoi(first), Some(atoi(second)), tail)
    }

    fn size_from_old_trailer(&mut self, f: &mut Cursor) -> MResult<i64> {
        let ofs = f.pos;
        Self::skip_space(f);
        if !Self::skip_string(f, b"xref") {
            return fail("cannot find xref marker");
        }
        Self::skip_space(f);
        loop {
            match f.peek() {
                Some(c) if c.is_ascii_digit() => {}
                _ => break,
            }
            let line = Self::read_line(f);
            let (_, len, tail) = Self::subsection_numbers(&line);
            let Some(len) = len else {
                return fail("xref subsection length missing");
            };
            if len < 0 {
                return fail("xref subsection length must be positive");
            }
            if let Some(tail) = &tail {
                if !tail.is_empty() {
                    f.pos = f.pos.saturating_sub(2 + tail.len());
                }
            }
            let t = f.pos;
            let mut n = 20usize;
            if len > 0 {
                let avail = f.data.len().saturating_sub(t);
                let got = avail.min(20);
                if got < 19 {
                    return fail("malformed xref table");
                }
                if got == 20 && f.data[t + 19] > 32 {
                    n = 19;
                } else {
                    n = got;
                }
            }
            f.pos = t.saturating_add(n.saturating_mul(len as usize)).min(f.data.len());
        }
        let mut buf = LexBuf::default();
        if lex(f, &mut buf, true) != Tok::Trailer {
            return fail("expected trailer marker");
        }
        if lex(f, &mut buf, true) != Tok::OpenDict {
            return fail("expected trailer dictionary");
        }
        let trailer = parse::parse_dict(f, &mut buf, 0)?;
        let size_obj = trailer.as_dict().and_then(|d| d.get("Size")).cloned();
        if matches!(size_obj, Some(MObj::Ref(..))) {
            return fail("trailer Size entry is indirect");
        }
        let size = size_obj.map(|v| v.to_int()).unwrap_or(0);
        if size < 0 || size > MAX_OBJECT_NUMBER + 1 {
            return fail("trailer Size entry out of range");
        }
        f.pos = ofs;
        Ok(size)
    }

    fn read_old_xref(&mut self, f: &mut Cursor) -> MResult<MObj> {
        let xref_len = self.size_from_old_trailer(f)?;
        Self::skip_space(f);
        if !Self::skip_string(f, b"xref") {
            return fail("cannot find xref marker");
        }
        Self::skip_space(f);
        loop {
            match f.peek() {
                Some(c) if c.is_ascii_digit() => {}
                _ => break,
            }
            let line = Self::read_line(f);
            let (start, len, tail) = Self::subsection_numbers(&line);
            let len = len.unwrap_or(0);
            if let Some(tail) = &tail {
                if !tail.is_empty() {
                    f.pos = f.pos.saturating_sub(2 + tail.len());
                }
            }
            if start < 0 || start > MAX_OBJECT_NUMBER || len < 0 || len > MAX_OBJECT_NUMBER
                || (len > 0 && len - 1 > MAX_OBJECT_NUMBER - start)
            {
                return fail("xref subsection out of range");
            }
            let _ = xref_len;
            {
                let section = self.sections.last_mut().unwrap();
                if section.num_objects < (start + len) as i32 {
                    section.num_objects = (start + len) as i32;
                }
            }
            let mut carried = 0usize;
            let mut scratch = [0u8; 21];
            for i in 0..len {
                let want = 20 - carried;
                let avail = f.data.len().saturating_sub(f.pos);
                if avail < want {
                    return fail("unexpected EOF in xref table");
                }
                scratch[carried..20].copy_from_slice(&f.data[f.pos..f.pos + want]);
                f.pos += want;
                let n = 20;
                let num = (start + i) as i32;
                let section = self.sections.last_mut().unwrap();
                let entry = section.entries.entry(num).or_default();
                if entry.kind == 0 {
                    let s = &scratch[..n];
                    let mut k = 0;
                    entry.num = num;
                    while k < n && is_white(s[k]) {
                        k += 1;
                    }
                    if k == n || !s[k].is_ascii_digit() {
                        return fail("xref offset missing");
                    }
                    let mut ofs: i64 = 0;
                    while k < n && s[k].is_ascii_digit() {
                        ofs = ofs.wrapping_mul(10).wrapping_add((s[k] - b'0') as i64);
                        k += 1;
                    }
                    while k < n && is_white(s[k]) {
                        k += 1;
                    }
                    if k == n || !s[k].is_ascii_digit() {
                        return fail("xref generation number missing");
                    }
                    let mut gen: i32 = 0;
                    while k < n && s[k].is_ascii_digit() {
                        gen = gen.wrapping_mul(10).wrapping_add((s[k] - b'0') as i32);
                        k += 1;
                    }
                    while k < n && is_white(s[k]) {
                        k += 1;
                    }
                    if k == n || !matches!(s[k], b'f' | b'n' | b'o') {
                        return fail("unexpected xref type");
                    }
                    entry.ofs = ofs;
                    entry.gen = gen;
                    entry.kind = s[k];
                    carried = (scratch[19] > 32) as usize;
                    if carried == 1 {
                        scratch[0] = scratch[19];
                    }
                }
            }
            if carried == 1 {
                f.unread();
            }
        }
        let mut buf = LexBuf::default();
        if lex(f, &mut buf, true) != Tok::Trailer {
            return fail("expected trailer marker");
        }
        if lex(f, &mut buf, true) != Tok::OpenDict {
            return fail("expected trailer dictionary");
        }
        self.last_xref_was_old_style = true;
        Ok(parse::parse_dict(f, &mut buf, 0)?)
    }

    fn read_new_xref(&mut self, f: &mut Cursor) -> MResult<MObj> {
        let ofs = f.pos as i64 - self.bias as i64;
        let mut buf = LexBuf::default();
        let ind = parse::parse_ind_obj(f, &mut buf).map_err(|(e, _)| MuError(e.0))?;
        let num = ind.num;
        if num == 0 {
            return fail("Trailer object number cannot be 0");
        }
        let mut trailer = ind.obj;
        let Some(tdict) = trailer.as_dict().cloned() else {
            return fail("xref stream missing Size entry");
        };
        let Some(size_obj) = tdict.get("Size").cloned() else {
            return fail("xref stream missing Size entry");
        };
        let size = self.resolve(&size_obj).to_int();
        if size == num as i64 {
            if let MObj::Dict(d) = &mut trailer {
                d.put(b"Size", MObj::Int(size + 1));
            }
        }
        let Some(w) = tdict.get("W").cloned() else {
            return fail("xref stream missing W entry");
        };
        let witems = match &w {
            MObj::Array(a) => a.clone(),
            _ => Vec::new(),
        };
        for k in 0..3 {
            if matches!(witems.get(k), Some(MObj::Ref(..))) {
                return fail("xref stream field width an indirect object");
            }
        }
        let wv = |k: usize| -> i64 { witems.get(k).map(|v| v.to_int()).unwrap_or(0).clamp(0, 8) };
        let (w0, w1, w2) = (wv(0), wv(1), wv(2));
        let index = tdict.get("Index").cloned().map(|v| self.resolve(&v));
        let tdict2 = trailer.as_dict().cloned().unwrap_or_default();
        let data = self.stream_data_with(&tdict2, num, ind.gen, ind.stm_ofs, true)?;
        let mut pos = 0usize;
        let read_section = |doc: &mut Document, i0: i64, i1: i64, pos: &mut usize| -> MResult<()> {
            if i0 < 0 || i0 > MAX_OBJECT_NUMBER || i1 < 0 || i1 > MAX_OBJECT_NUMBER
                || (i1 > 0 && i1 - 1 > MAX_OBJECT_NUMBER - i0)
            {
                return fail("xref subsection out of range");
            }
            {
                let section = doc.sections.last_mut().unwrap();
                if section.num_objects < (i0 + i1) as i32 {
                    section.num_objects = (i0 + i1) as i32;
                }
            }
            for i in i0..i0 + i1 {
                if *pos >= data.len() {
                    return fail("truncated xref stream");
                }
                let read = |width: i64, pos: &mut usize| -> i64 {
                    let mut v: i64 = 0;
                    for _ in 0..width {
                        let b = data.get(*pos).map(|b| *b as i64).unwrap_or(-1);
                        *pos += 1;
                        v = (v << 8).wrapping_add(b);
                    }
                    v
                };
                let a = read(w0, pos);
                let b = read(w1, pos);
                let c = read(w2, pos);
                let section = doc.sections.last_mut().unwrap();
                let entry = section.entries.entry(i as i32).or_default();
                if entry.kind == 0 {
                    let t = if w0 != 0 { a } else { 1 };
                    entry.kind = match t {
                        0 => b'f',
                        1 => b'n',
                        2 => b'o',
                        _ => 0,
                    };
                    entry.ofs = if w1 != 0 { b } else { 0 };
                    entry.gen = if w2 != 0 { c as i32 } else { 0 };
                    entry.num = i as i32;
                }
            }
            Ok(())
        };
        match index {
            None | Some(MObj::Null) => read_section(self, 0, size, &mut pos)?,
            Some(MObj::Array(items)) => {
                let mut t = 0;
                while t < items.len() {
                    let i0 = items.get(t).map(|v| v.to_int()).unwrap_or(0);
                    let i1 = items.get(t + 1).map(|v| v.to_int()).unwrap_or(0);
                    read_section(self, i0, i1, &mut pos)?;
                    t += 2;
                }
            }
            Some(_) => {}
        }
        let entry = self.populating(num);
        entry.ofs = ofs;
        entry.gen = ind.gen;
        entry.num = num;
        entry.stm_ofs = ind.stm_ofs;
        entry.obj = Some(trailer.clone());
        entry.kind = b'n';
        self.last_xref_was_old_style = false;
        Ok(trailer)
    }

    fn id_and_password(&mut self) -> MResult<()> {
        let trailer = self.trailer();
        let tdict = trailer.as_dict().cloned().unwrap_or_default();
        let encrypt = tdict.get("Encrypt").map(|v| self.resolve(v));
        let id = tdict.get("ID").map(|v| self.resolve(v));
        if let Some(MObj::Dict(ed)) = &encrypt {
            let ed = ed.clone();
            let id = id.unwrap_or(MObj::Null);
            let id = match id {
                MObj::Array(items) => MObj::Array(items.iter().map(|i| self.resolve(i)).collect()),
                other => other,
            };
            let crypt = Crypt::new(self, &ed, &id)?;
            self.crypt = Some(crypt);
        }
        self.authenticate("");
        Ok(())
    }

    /// `pdf_authenticate_password`.
    pub fn authenticate(&mut self, password: &str) -> bool {
        match self.crypt.as_mut() {
            None => true,
            Some(crypt) => crypt.authenticate(password) != 0,
        }
    }

    pub fn needs_password(&mut self) -> bool {
        if self.crypt.is_none() {
            return false;
        }
        !self.authenticate("")
    }

    // ------------------------------------------------------------------------------------------
    // repair
    // ------------------------------------------------------------------------------------------

    /// `pdf_repair_xref_aux` with `id_and_password` in the middle.
    pub fn repair_xref(&mut self, with_password: bool) -> MResult<()> {
        let roots = self.repair_xref_base()?;
        if with_password {
            self.id_and_password()?;
        }
        self.repair_obj_stms();
        for root in roots.iter().rev() {
            if let MObj::Ref(n, _) = root {
                let value = self.resolve(root);
                if matches!(value, MObj::Dict(_)) {
                    let r = MObj::Ref(*n, root_gen(root));
                    if let Some(t) = self.trailer_mut() {
                        t.put(b"Root", r);
                    }
                    break;
                }
            }
        }
        self.repair_trailer();
        Ok(())
    }

    fn repair_xref_base(&mut self) -> MResult<Vec<MObj>> {
        if self.repair_attempted {
            return fail("Repair failed already - not trying again");
        }
        self.bias = 0;
        self.repair_attempted = true;
        self.sections.clear();
        let data = self.data.clone();
        let mut f = Cursor::new(&data, 0);
        let mut buf = LexBuf::default();
        let mut roots: Vec<MObj> = Vec::new();
        let mut encrypt: Option<MObj> = None;
        let mut id: Option<MObj> = None;
        let mut info: Option<MObj> = None;
        struct L {
            num: i32,
            gen: i32,
            ofs: i64,
            stm_ofs: usize,
            stm_len: i64,
        }
        let mut list: Vec<L> = Vec::new();
        let mut maxnum = 0i32;
        let n = data.len().min(1024);
        if n >= 5 {
            for j in 0..n - 5 {
                if &data[j..j + 5] == b"%PDF-" || &data[j..j + 5] == b"%FDF-" {
                    f.pos = (j + 8).min(data.len());
                    break;
                }
            }
        }
        loop {
            match f.read_byte() {
                Some(b' ') | Some(b'%') => continue,
                Some(_) => {
                    f.unread();
                    break;
                }
                None => break,
            }
        }
        let (mut num, mut gen) = (0i64, 0i64);
        let (mut numofs, mut genofs) = (0usize, 0usize);
        let mut tmpofs;
        'outer: loop {
            tmpofs = f.pos;
            let mut tok = lex(&mut f, &mut buf, false);
            loop {
                match tok {
                    Tok::Int => {
                        if buf.i < 0 {
                            num = 0;
                            gen = 0;
                            continue 'outer;
                        }
                        numofs = genofs;
                        num = gen;
                        genofs = tmpofs;
                        gen = buf.i;
                        continue 'outer;
                    }
                    Tok::Obj => {
                        let mut root = None;
                        let result = self.repair_obj(&mut f, &mut buf, &mut encrypt, &mut id, &mut root);
                        let (next, stm_ofs, stm_len, after) = match result {
                            Ok(r) => r,
                            Err(e) => {
                                if roots.is_empty() {
                                    return Err(e);
                                }
                                break 'outer;
                            }
                        };
                        if let Some(r) = root {
                            roots.push(r);
                        }
                        tmpofs = after;
                        if num <= 0 || num > MAX_OBJECT_NUMBER {
                            tok = next;
                            continue;
                        }
                        let g = gen.clamp(0, 65535) as i32;
                        list.push(L { num: num as i32, gen: g, ofs: numofs as i64, stm_ofs, stm_len });
                        if num as i32 > maxnum {
                            maxnum = num as i32;
                        }
                        tok = next;
                        continue;
                    }
                    Tok::OpenDict => {
                        let dict = match parse::parse_dict(&mut f, &mut buf, 0) {
                            Ok(d) => d,
                            Err(_) => continue 'outer,
                        };
                        let d = dict.as_dict().cloned().unwrap_or_default();
                        if let Some(v) = d.get("Encrypt") {
                            encrypt = Some(v.clone());
                        }
                        if let Some(v) = d.get("ID") {
                            if id.is_none() || encrypt.is_none() || d.get("Encrypt").is_some() {
                                id = Some(v.clone());
                            }
                        }
                        if let Some(v) = d.get("Root") {
                            roots.push(v.clone());
                        }
                        if let Some(v) = d.get("Info") {
                            info = Some(v.clone());
                        }
                        continue 'outer;
                    }
                    Tok::Eof => break 'outer,
                    Tok::Error => {
                        // pdf_lex_no_string does not throw; an error token resets the numbers.
                        num = 0;
                        gen = 0;
                        continue 'outer;
                    }
                    _ => {
                        num = 0;
                        gen = 0;
                        continue 'outer;
                    }
                }
            }
        }
        if list.is_empty() {
            return fail("no objects found");
        }
        let mut section = Section { num_objects: maxnum + 1, ..Default::default() };
        for i in 1..maxnum {
            section.entries.insert(i, Entry { kind: b'f', ..Default::default() });
        }
        self.sections.push(section);
        for l in &list {
            let e = self.populating(l.num);
            e.kind = b'n';
            e.ofs = l.ofs;
            e.gen = l.gen;
            e.num = l.num;
            e.stm_ofs = l.stm_ofs;
            e.obj = None;
        }
        for l in &list {
            if encrypt.is_none() && l.stm_len >= 0 {
                if let Ok(()) = self.cache_object(l.num) {
                    if let Some(Some(MObj::Dict(d))) = self.entry_mut(l.num).map(|e| e.obj.as_mut()) {
                        d.put(b"Length", MObj::Int(l.stm_len));
                    }
                }
            }
        }
        {
            let e = self.populating(0);
            e.kind = b'f';
            e.ofs = 0;
            e.gen = 65535;
            e.num = 0;
            e.stm_ofs = 0;
        }
        let mut next = 0i64;
        for i in (0..self.xref_len()).rev() {
            let e = self.populating(i);
            if e.kind == b'f' {
                e.ofs = next;
                if e.gen < 65535 {
                    e.gen += 1;
                }
                next = i as i64;
            }
        }
        let mut trailer = MDict::new();
        trailer.put(b"Size", MObj::Int(maxnum as i64 + 1));
        if let Some(info) = info {
            trailer.put(b"Info", info);
        }
        if let Some(encrypt) = encrypt {
            trailer.put(b"Encrypt", encrypt);
        }
        if let Some(id) = id {
            trailer.put(b"ID", id);
        }
        self.sections[0].trailer = Some(MObj::Dict(trailer));
        Ok(roots)
    }

    /// `pdf_repair_obj`: the next token, where the stream begins and its length, and the
    /// offset before the next token.
    fn repair_obj(
        &mut self,
        f: &mut Cursor,
        buf: &mut LexBuf,
        encrypt: &mut Option<MObj>,
        id: &mut Option<MObj>,
        root: &mut Option<MObj>,
    ) -> MResult<(Tok, usize, i64, usize)> {
        let mut stm_len: i64 = 0;
        let mut stmofs = 0usize;
        let mut stmlen: i64 = -1;
        let mut tmpofs = f.pos;
        let mut tok = lex(f, buf, true);
        if tok == Tok::Eof {
            return fail("truncated object");
        }
        if tok == Tok::OpenDict {
            let dict = match parse::parse_dict(f, buf, 0) {
                Ok(d) => d,
                Err(e) => {
                    if f.eof() {
                        return Err(e.into());
                    }
                    MObj::Dict(MDict::new())
                }
            };
            let d = dict.as_dict().cloned().unwrap_or_default();
            if let Some(t) = d.get("Type") {
                if t.is_name("XRef") {
                    if let Some(v) = d.get("Encrypt") {
                        *encrypt = Some(v.clone());
                    }
                    if let Some(v) = d.get("ID") {
                        *id = Some(v.clone());
                    }
                    *root = d.get("Root").cloned();
                }
            }
            if let Some(MObj::Int(v)) = d.get("Length") {
                stm_len = *v;
            }
            tok = lex(f, buf, true);
        }
        while !matches!(tok, Tok::Stream | Tok::EndObj | Tok::Error | Tok::Eof | Tok::Int) {
            tmpofs = f.pos;
            tok = lex(f, buf, true);
        }
        if tok == Tok::Stream {
            if f.read_byte() == Some(b'\r') {
                if f.peek() == Some(b'\n') {
                    f.read_byte();
                }
            }
            stmofs = f.pos;
            let mut found = false;
            if stm_len > 0 {
                let target = stmofs.saturating_add(stm_len as usize);
                if target <= f.data.len() {
                    f.pos = target;
                    if lex(f, buf, true) == Tok::EndStream {
                        found = true;
                    }
                }
                if !found {
                    f.pos = stmofs;
                }
            }
            if !found {
                let mut window: Vec<u8> = f.data[f.pos..(f.pos + 9).min(f.data.len())].to_vec();
                f.pos = (f.pos + 9).min(f.data.len());
                window.resize(9, 0);
                while &window[..] != b"endstream" {
                    let Some(c) = f.read_byte() else { break };
                    window.remove(0);
                    window.push(c);
                }
                stmlen = f.pos as i64 - stmofs as i64 - 9;
            }
            tmpofs = f.pos;
            tok = lex(f, buf, true);
            if tok == Tok::EndObj {
                tmpofs = f.pos;
                tok = lex(f, buf, true);
            }
        }
        Ok((tok, stmofs, if stmofs == 0 { -1 } else { stmlen }, tmpofs))
    }

    fn repair_obj_stms(&mut self) {
        let xref_len = self.xref_len();
        for i in 0..xref_len {
            let has_stream = self.entry(i).map(|e| e.stm_ofs != 0).unwrap_or(false);
            if !has_stream {
                continue;
            }
            let value = self.load_object(i);
            let is_objstm = value.as_dict().and_then(|d| d.get("Type")).is_some_and(|t| t.is_name("ObjStm"));
            if is_objstm {
                let _ = self.repair_obj_stm(i);
            }
        }
        for i in 0..xref_len {
            let (kind, ofs) = match self.entry(i) {
                Some(e) => (e.kind, e.ofs),
                None => continue,
            };
            if kind == b'o' && self.entry(ofs as i32).map(|e| e.kind) != Some(b'n') {
                if let Some(e) = self.entry_mut(i) {
                    e.kind = b'f';
                }
            }
        }
    }

    fn entry_offset(&self, num: i32) -> i64 {
        let Some(e) = self.sections.last().and_then(|s| s.entries.get(&num)) else { return 0 };
        match e.kind {
            0 | b'f' => 0,
            b'n' => e.ofs,
            _ => match self.sections.last().and_then(|s| s.entries.get(&(e.ofs as i32))) {
                Some(x) if x.kind == b'n' => x.ofs,
                _ => -1,
            },
        }
    }

    fn repair_obj_stm(&mut self, stm_num: i32) -> MResult<()> {
        let obj = self.load_object(stm_num);
        let count = obj.as_dict().and_then(|d| d.get("N")).map(|v| self.resolve(v).to_int()).unwrap_or(0);
        let data = self.stream_data(stm_num)?;
        let mut f = Cursor::new(&data, 0);
        let mut buf = LexBuf::default();
        for i in 0..count.max(0) {
            if lex(&mut f, &mut buf, true) != Tok::Int {
                return fail("corrupt object stream");
            }
            let n = buf.i;
            if n < 0 || n >= MAX_OBJECT_NUMBER {
                continue;
            }
            let n = n as i32;
            let mut replace = true;
            let existing = self.sections.last().and_then(|s| s.entries.get(&n)).map(|e| e.kind).unwrap_or(0);
            if existing != 0 && existing != b'f' {
                let existing_offset = self.entry_offset(n);
                if existing_offset >= 0 {
                    let this_offset = self.entry_offset(stm_num);
                    if existing_offset > this_offset {
                        replace = false;
                    }
                }
            }
            if replace {
                let e = self.populating(n);
                e.ofs = stm_num as i64;
                e.gen = i as i32;
                e.num = n;
                e.stm_ofs = 0;
                e.obj = None;
                e.kind = b'o';
            }
            if lex(&mut f, &mut buf, true) != Tok::Int {
                return fail("corrupt object stream");
            }
        }
        Ok(())
    }

    fn repair_trailer(&mut self) {
        let xref_len = self.xref_len();
        let tdict = self.trailer().as_dict().cloned().unwrap_or_default();
        let mut hasroot = tdict.get("Root").is_some();
        let mut hasinfo = tdict.get("Info").is_some();
        let mut i = xref_len - 1;
        while i > 0 && (!hasinfo || !hasroot) {
            let kind = self.entry(i).map(|e| e.kind).unwrap_or(0);
            if kind == 0 || kind == b'f' {
                i -= 1;
                continue;
            }
            if self.cache_object(i).is_err() {
                i -= 1;
                continue;
            }
            let dict = self.load_object(i);
            if !hasroot {
                if let Some(t) = dict.as_dict().and_then(|d| d.get("Type")) {
                    if t.is_name("Catalog") {
                        if let Some(tr) = self.trailer_mut() {
                            tr.put(b"Root", MObj::Ref(i, 0));
                        }
                        hasroot = true;
                    }
                }
            }
            if !hasinfo {
                if let Some(d) = dict.as_dict() {
                    if d.get("Creator").is_some() || d.get("Producer").is_some() {
                        if let Some(tr) = self.trailer_mut() {
                            tr.put(b"Info", MObj::Ref(i, 0));
                        }
                        hasinfo = true;
                    }
                }
            }
            i -= 1;
        }
        if self.crypt.is_some() {
            // Objects are reloaded so that strings are decrypted.
            for section in self.sections.iter_mut() {
                for e in section.entries.values_mut() {
                    if e.kind == b'n' || e.kind == b'o' {
                        e.obj = None;
                    }
                }
            }
            let crypt = self.crypt.take();
            let tdict = self.trailer().as_dict().cloned().unwrap_or_default();
            if let Some(v) = tdict.get("Encrypt") {
                self.resolve(v);
            }
            if let Some(v) = tdict.get("ID") {
                self.resolve(v);
            }
            self.crypt = crypt;
        }
    }

    // ------------------------------------------------------------------------------------------
    // objects
    // ------------------------------------------------------------------------------------------

    /// `pdf_cache_object`.
    pub fn cache_object(&mut self, num: i32) -> MResult<()> {
        if num <= 0 || num >= self.xref_len() {
            return fail("object out of range");
        }
        loop {
            let Some(e) = self.entry(num).cloned() else {
                return fail("cannot find object in xref");
            };
            if e.obj.is_some() {
                return Ok(());
            }
            match e.kind {
                b'f' => {
                    self.entry_mut(num).unwrap().obj = Some(MObj::Null);
                    return Ok(());
                }
                b'n' => {
                    let data = self.data.clone();
                    let start = (self.bias as i64).saturating_add(e.ofs);
                    let mut f = Cursor::new(&data, usize::try_from(start).unwrap_or(usize::MAX).min(data.len()));
                    let mut buf = LexBuf::default();
                    let mut try_repair = false;
                    let mut parsed = None;
                    match parse::parse_ind_obj(&mut f, &mut buf) {
                        Ok(ind) => parsed = Some(ind),
                        Err((error, repair)) => {
                            if !repair {
                                return Err(error.into());
                            }
                            try_repair = true;
                        }
                    }
                    if let Some(ind) = &parsed {
                        if ind.num != num {
                            let x = self.entry_mut(num).unwrap();
                            x.kind = b'f';
                            x.ofs = -1;
                            x.gen = 0;
                            x.num = 0;
                            x.stm_ofs = 0;
                            x.obj = None;
                            try_repair = !self.repair_attempted;
                            parsed = None;
                        }
                    }
                    if try_repair {
                        if self.repair_xref(false).is_err() {
                            return fail("cannot parse object");
                        }
                        continue;
                    }
                    let Some(ind) = parsed else {
                        // The entry is now free.
                        continue;
                    };
                    let mut obj = ind.obj;
                    if let Some(crypt) = &self.crypt {
                        crypt.decrypt_obj(&mut obj, e.num, e.gen);
                    }
                    let x = self.entry_mut(num).unwrap();
                    x.stm_ofs = ind.stm_ofs;
                    x.obj = Some(obj);
                    return Ok(());
                }
                b'o' | b'O' => {
                    if self.loading_objstm.contains(&num) {
                        return fail("recursive object stream lookup");
                    }
                    self.loading_objstm.push(num);
                    let result = self.load_obj_stm(e.ofs as i32);
                    self.loading_objstm.retain(|n| *n != num);
                    result?;
                    let loaded = self.entry(num).map(|x| x.obj.is_some()).unwrap_or(false);
                    if !loaded {
                        if let Some(x) = self.entry_mut(num) {
                            x.kind = b'f';
                        }
                        if self.repair_attempted {
                            return fail("object was not found in its object stream");
                        }
                        if self.repair_xref(false).is_err() {
                            return fail("cannot parse object");
                        }
                        continue;
                    }
                    return Ok(());
                }
                _ => return fail("cannot find object in xref"),
            }
        }
    }

    fn load_obj_stm(&mut self, num: i32) -> MResult<()> {
        if num <= 0 || num >= self.xref_len() {
            return fail("corrupt object stream");
        }
        if let Err(e) = self.cache_object(num) {
            if let Some(x) = self.entry_mut(num) {
                x.kind = b'f';
            }
            return Err(e);
        }
        if self.entry(num).map(|x| x.kind) == Some(b'f') {
            return fail("corrupt object stream");
        }
        let objstm = self.entry(num).and_then(|x| x.obj.clone()).unwrap_or(MObj::Null);
        let d = objstm.as_dict().cloned().unwrap_or_default();
        let count = d.get("N").map(|v| self.resolve(v).to_int()).unwrap_or(0);
        let first = d.get("First").map(|v| self.resolve(v).to_int()).unwrap_or(0);
        if count < 0 || count > MAX_OBJECT_NUMBER {
            return fail("number of objects in object stream out of range");
        }
        let xref_len = self.xref_len() as i64;
        let data = self.stream_data(num)?;
        let mut f = Cursor::new(&data, 0);
        let mut buf = LexBuf::default();
        let mut found: Vec<(i64, i64)> = Vec::new();
        for _ in 0..count {
            if lex(&mut f, &mut buf, true) != Tok::Int {
                return fail("corrupt object stream");
            }
            let n = buf.i;
            if lex(&mut f, &mut buf, true) != Tok::Int {
                return fail("corrupt object stream");
            }
            let o = buf.i;
            if n > 0 && n < xref_len {
                found.push((n, o));
            }
        }
        for k in 0..found.len() {
            let (n, o) = found[k];
            let offset = first + o;
            let end = if k + 1 < found.len() {
                let length = found[k + 1].1.wrapping_sub(o);
                offset.saturating_add(length.max(0))
            } else {
                i64::MAX
            };
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
            let stop = usize::try_from(end).unwrap_or(usize::MAX).min(data.len()).max(start);
            let sub = &data[start..stop];
            let mut c = Cursor::new(sub, 0);
            let obj = parse::parse_stm_obj(&mut c, &mut buf)?;
            if let Some(e) = self.entry_mut(n as i32) {
                if (e.kind == b'o' || e.kind == b'O') && e.ofs == num as i64 {
                    if e.obj.is_none() {
                        if obj == MObj::Null {
                            e.kind = b'f';
                        }
                        e.obj = Some(obj);
                    }
                }
            }
        }
        Ok(())
    }

    /// `pdf_load_object`: the value of an object, or null.
    pub fn load_object(&mut self, num: i32) -> MObj {
        if num <= 0 || num >= self.xref_len() {
            return MObj::Null;
        }
        match self.cache_object(num) {
            Ok(()) => self.entry(num).and_then(|e| e.obj.clone()).unwrap_or(MObj::Null),
            Err(_) => MObj::Null,
        }
    }

    /// `pdf_resolve_indirect`: follows references (by object number only).
    pub fn resolve(&mut self, obj: &MObj) -> MObj {
        let mut current = obj.clone();
        let mut depth = 0;
        while let MObj::Ref(n, _) = current {
            depth += 1;
            if depth > 10 {
                return MObj::Null;
            }
            current = self.load_object(n);
        }
        current
    }

    /// `pdf_dict_get` with the dictionary and the value resolved.
    pub fn dict_get(&mut self, obj: &MObj, key: &str) -> MObj {
        match self.resolve(obj) {
            MObj::Dict(d) => match d.get(key) {
                Some(v) => self.resolve(v),
                None => MObj::Null,
            },
            _ => MObj::Null,
        }
    }

    /// `pdf_dict_get` without resolving the value.
    pub fn dict_get_raw(&mut self, obj: &MObj, key: &str) -> Option<MObj> {
        match self.resolve(obj) {
            MObj::Dict(d) => d.get(key).cloned(),
            _ => None,
        }
    }

    /// Whether the object is a stream: `pdf_is_stream`.
    pub fn is_stream(&mut self, num: i32) -> bool {
        if num <= 0 || num >= self.xref_len() {
            return false;
        }
        if self.cache_object(num).is_err() {
            return false;
        }
        self.entry(num).map(|e| e.stm_ofs != 0).unwrap_or(false)
    }

    // ------------------------------------------------------------------------------------------
    // streams
    // ------------------------------------------------------------------------------------------

    /// The raw data of a stream (`pdf_open_raw_filter`): `/Length` bytes and whatever follows
    /// up to `endstream`, decrypted.
    pub fn raw_stream(&mut self, dict: &MDict, num: i32, gen: i32, stm_ofs: usize, xref_stream: bool) -> Vec<u8> {
        let length = match dict.get("Length") {
            Some(v) => self.resolve(v).to_int64(),
            None => 0,
        };
        let file_size = self.data.len() as i64;
        let len = if length < 0 || length > file_size { 0 } else { length } as usize;
        let data = &self.data;
        let start = stm_ofs.min(data.len());
        let first = (start + len).min(data.len());
        let mut raw = data[start..first].to_vec();
        // The endstream filter distrusts the length and reads on to the end marker.
        let rest = &data[first..];
        let (extra_end, _) = match rest.windows(9).position(|w| w == b"endstream") {
            Some(p) => {
                let mut e = p;
                if e > 0 && rest[e - 1] == b'\n' {
                    e -= 1;
                }
                if e > 0 && rest[e - 1] == b'\r' {
                    e -= 1;
                }
                (e, true)
            }
            None => (rest.len(), false),
        };
        raw.extend_from_slice(&rest[..extra_end]);
        if xref_stream {
            return raw;
        }
        let has_crypt = has_crypt_filter(self, dict);
        if let Some(crypt) = &self.crypt {
            if !has_crypt {
                return crypt.decrypt_stream(&raw, num, gen);
            }
        }
        raw
    }

    fn stream_data_with(&mut self, dict: &MDict, num: i32, gen: i32, stm_ofs: usize, xref_stream: bool) -> MResult<Vec<u8>> {
        let raw = self.raw_stream(dict, num, gen, stm_ofs, xref_stream);
        self.decode_with(dict, raw)
    }

    /// The decoded data of a stream object: `pdf_load_stream_number`.
    pub fn stream_data(&mut self, num: i32) -> MResult<Vec<u8>> {
        self.cache_object(num)?;
        let e = self.entry(num).cloned().unwrap();
        if e.stm_ofs == 0 {
            return fail("object is not a stream");
        }
        let dict = e.obj.as_ref().and_then(|o| o.as_dict()).cloned().unwrap_or_default();
        self.stream_data_with(&dict, e.num, e.gen, e.stm_ofs, false)
    }

    /// Decodes stream data with the filters of the dictionary.
    pub fn decode_with(&mut self, dict: &MDict, data: Vec<u8>) -> MResult<Vec<u8>> {
        let filters = dict.get("Filter").or_else(|| dict.get("F")).cloned().map(|v| self.resolve(&v));
        let params = dict.get("DecodeParms").or_else(|| dict.get("DP")).cloned().map(|v| self.resolve(&v));
        let list: Vec<(MObj, MObj)> = match filters {
            Some(MObj::Name(n)) => vec![(MObj::Name(n), params.unwrap_or(MObj::Null))],
            Some(MObj::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let p = match &params {
                        Some(MObj::Array(ps)) => ps.get(i).cloned().unwrap_or(MObj::Null),
                        _ => MObj::Null,
                    };
                    (self.resolve(f), self.resolve(&p))
                })
                .collect(),
            _ => Vec::new(),
        };
        let mut data = data;
        for (f, p) in list {
            let MObj::Name(name) = f else { continue };
            let pd = p.as_dict().cloned().unwrap_or_default();
            let geti = |doc: &mut Document, key: &str, default: i64| -> i64 {
                match pd.get(key) {
                    Some(v) => doc.resolve(v).to_int(),
                    None => default,
                }
            };
            let predictor = geti(self, "Predictor", 1);
            let columns = geti(self, "Columns", 1);
            let colors = geti(self, "Colors", 1);
            let bpc = geti(self, "BitsPerComponent", 8);
            let apply_predictor = |d: Vec<u8>| -> Vec<u8> {
                if predictor >= 10 {
                    filters::png(&d, columns, colors, bpc).unwrap_or(d)
                } else if predictor == 2 {
                    filters::tiff(&d, columns, colors, bpc).unwrap_or(d)
                } else {
                    d
                }
            };
            data = match name.as_slice() {
                b"FlateDecode" | b"Fl" => apply_predictor(match filters::flate(&data) {
                    Ok(d) => d,
                    Err(_) => return fail("zlib error"),
                }),
                b"LZWDecode" | b"LZW" => {
                    let early = geti(self, "EarlyChange", 1) != 0;
                    apply_predictor(filters::lzw(&data, early).unwrap_or_default())
                }
                b"ASCIIHexDecode" | b"AHx" => filters::ascii_hex(&data).unwrap_or_default(),
                b"ASCII85Decode" | b"A85" => filters::ascii85(&data).unwrap_or_default(),
                b"RunLengthDecode" | b"RL" => run_length(&data),
                b"Crypt" => data,
                _ => return fail("unsupported filter"),
            };
        }
        Ok(data)
    }
}

fn root_gen(obj: &MObj) -> i32 {
    match obj {
        MObj::Ref(_, g) => *g,
        _ => 0,
    }
}

fn has_crypt_filter(doc: &mut Document, dict: &MDict) -> bool {
    let filters = dict.get("Filter").or_else(|| dict.get("F")).cloned().map(|v| doc.resolve(&v));
    match filters {
        Some(MObj::Name(n)) => n == b"Crypt",
        Some(MObj::Array(items)) => items.iter().any(|i| doc.resolve(i).is_name("Crypt")),
        _ => false,
    }
}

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
            out.extend(std::iter::repeat(data[i]).take(257 - length as usize));
            i += 1;
        }
    }
    out
}
