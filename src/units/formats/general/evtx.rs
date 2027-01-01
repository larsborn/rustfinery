//! `evtx`: extracts the records of Windows Event Log files. Includes a port of the parts of the
//! third-party package `python-evtx` (v0.8) that the reference uses: the file header and chunk
//! iteration, the record framing, BinXML with templates and substitutions, and the XML view of a
//! record (`Evtx.Views.evtx_record_xml_view`).
//!
//! python-evtx parses lazily and caches per chunk which strings and templates it has seen. The
//! port follows the same order of evaluation, because it decides which records can be rendered:
//! a name or template that a record refers to has to be in the chunk's hash table or must have
//! been defined inline by an earlier node. Nothing is verified (no magic, no checksums); every
//! exception that python-evtx raises ends the unit after the records that were already emitted.

use std::collections::{HashMap, HashSet};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::float_repr;

/// Extract data from Windows Event Log files (EVTX).
#[derive(Default)]
pub struct Evtx;

impl Unit for Evtx {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let raw = args.flag("raw");
        let buf: &[u8] = &data.data;
        let file = Reader { b: buf };
        // `FileHeader.chunks`
        let chunk_count = file.u16(0x2A)? as usize;
        let mut ofs = file.u16(0x28)? as usize;
        let mut index = 0;
        while ofs + 0x10000 <= buf.len() && index < chunk_count {
            let mut parser = Parser::new(buf, ofs);
            parser.records(raw, out)?;
            ofs += 0x10000;
            index += 1;
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        Some(data.starts_with(b"ElfFile"))
    }
}

// ------------------------------------------------------------------------------------------------
// Reading the buffer like `Evtx.BinaryParser.Block`

fn overrun(offset: i64, length: usize) -> Error {
    let hex = |v: i64| if v < 0 { format!("-{:#x}", -v) } else { format!("{:#x}", v) };
    Error::Value(format!(
        "Tried to parse beyond the end of the file (read: {}, buffer length: {})",
        hex(offset),
        hex(length as i64)
    ))
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    /// `struct.unpack_from` bounds: a negative offset counts from the end of the buffer.
    fn at(&self, offset: i64, n: usize) -> Result<&'a [u8]> {
        let len = self.b.len() as i64;
        let mut o = offset;
        if o < 0 {
            o += len;
            if o < 0 {
                return Err(overrun(offset, self.b.len()));
            }
        }
        if o + n as i64 > len {
            return Err(overrun(offset, self.b.len()));
        }
        let o = o as usize;
        Ok(&self.b[o..o + n])
    }

    fn u8(&self, o: impl Into<i64>) -> Result<u8> {
        Ok(self.at(o.into(), 1)?[0])
    }

    fn u16(&self, o: impl Into<i64>) -> Result<u16> {
        let s = self.at(o.into(), 2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32(&self, o: impl Into<i64>) -> Result<u32> {
        let s = self.at(o.into(), 4)?;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }

    fn u64(&self, o: impl Into<i64>) -> Result<u64> {
        let s = self.at(o.into(), 8)?;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }

    /// `unpack_binary`: an empty result for length zero, otherwise all bytes must be present.
    fn binary(&self, o: i64, n: usize) -> Result<&'a [u8]> {
        if n == 0 {
            return Ok(&[]);
        }
        self.at(o, n)
    }

    /// A Python slice `buf[start:end]` with non-negative bounds.
    fn slice(&self, start: i64, end: i64) -> &'a [u8] {
        let len = self.b.len() as i64;
        let s = start.clamp(0, len);
        let e = end.clamp(0, len);
        if e <= s {
            return &[];
        }
        &self.b[s as usize..e as usize]
    }
}

/// `bytes.decode("utf16")`: a byte order mark selects and is removed, little endian otherwise;
/// strict about odd lengths and unpaired surrogates.
fn decode_utf16(data: &[u8]) -> Result<String> {
    let fail = |what: &str| Error::Value(format!("'utf-16' codec can't decode bytes: {}", what));
    let (big, body) = match data {
        [0xFF, 0xFE, rest @ ..] => (false, rest),
        [0xFE, 0xFF, rest @ ..] => (true, rest),
        _ => (false, data),
    };
    let mut units = Vec::with_capacity(body.len() / 2);
    for pair in body.chunks(2) {
        if pair.len() < 2 {
            return Err(fail("truncated data"));
        }
        units.push(if big { u16::from_be_bytes([pair[0], pair[1]]) } else { u16::from_le_bytes([pair[0], pair[1]]) });
    }
    let mut out = String::with_capacity(units.len());
    for c in char::decode_utf16(units.iter().copied()) {
        match c {
            Ok(c) => out.push(c),
            Err(_) => return Err(fail("illegal UTF-16 surrogate")),
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------
// Rendering helpers from `Evtx.Views`

/// `escape_value`: `xml.sax.saxutils.escape`, then character references for everything that is
/// not ASCII, then removal of the restricted control characters.
fn escape_value(s: &str, acc: &mut String) {
    for c in s.chars() {
        match c {
            '&' => acc.push_str("&amp;"),
            '<' => acc.push_str("&lt;"),
            '>' => acc.push_str("&gt;"),
            '\x01'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\x7f' => {}
            c if (c as u32) >= 0x80 => {
                acc.push_str("&#");
                acc.push_str(&(c as u32).to_string());
                acc.push(';');
            }
            c => acc.push(c),
        }
    }
}

/// `validate_name`: the pattern is only matched at the start, so only the first character counts.
fn validate_name(s: &str) -> Result<&str> {
    match s.chars().next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => Ok(s),
        _ => Err(Error::Value(format!("invalid xml name: {}", s))),
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

/// Civil date of a day count relative to 1970-01-01.
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

fn isoformat(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, us: i64) -> String {
    let mut r = format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, mo, d, h, mi, s);
    if us != 0 {
        r.push_str(&format!(".{:06}", us));
    }
    r
}

/// `parse_filetime(q).isoformat(" ")`. The value goes through a float and
/// `datetime.fromtimestamp(t, timezone.utc)`, which rounds the microseconds half to even. The
/// oracle runs on Windows, where the C runtime accepts only times from 1969-12-31 12:00:00 to
/// 3001-01-19 21:59:59; anything else (like zero) gives `datetime.min`.
fn filetime_string(q: u64) -> String {
    const MIN: &str = "0001-01-01 00:00:00";
    if q == 0 {
        return MIN.into();
    }
    let t = (q as f64) * 1e-7 - 11644473600.0;
    let mut int = t.trunc();
    let frac = t - int;
    let x = frac * 1e6;
    let mut us = x.round();
    if (x - us).abs() == 0.5 {
        us = 2.0 * (x / 2.0).round();
    }
    if us >= 1e6 {
        us -= 1e6;
        int += 1.0;
    } else if us < 0.0 {
        us += 1e6;
        int -= 1.0;
    }
    if !(-43200.0..=32536850399.0).contains(&int) {
        return MIN.into();
    }
    let secs = int as i64;
    let (y, mo, d) = civil(secs.div_euclid(86400));
    let rem = secs.rem_euclid(86400);
    let mut r = isoformat(y, mo, d, rem / 3600, rem / 60 % 60, rem % 60, us as i64);
    r.push_str("+00:00");
    r
}

// ------------------------------------------------------------------------------------------------
// BinXML nodes

/// Deeply nested BinXML makes the reference fail with a `RecursionError`. The parser counts the
/// Python frames that python-evtx would have on the stack (`frames` is the depth of the frame
/// that runs the current loop: `_children`, `rec` or `render_root_node`), and fails where Python
/// exceeds its recursion limit of 1000. The depth of `render_root_node` for a record,
/// `FRAME_BASE`, was measured with `conformance/tools/ask.py` (nested elements, attributes and
/// BinXML substitutions; see temp/formats2/evtx/depth.py); the other offsets are the frames of
/// python-evtx between the respective calls.
const FRAME_LIMIT: usize = 1000;
const FRAME_BASE: usize = 8;
/// From `_children` of a parent to `_children` of an element or attribute child: `length`
/// (memoized), `children` (memoized), `_children`.
const FRAMES_CONTAINER: usize = 5;
/// From `_children` to the body of a template through `TemplateInstanceNode.find_end_of_stream`.
const FRAMES_TEMPLATE: usize = 7;
/// From the frame that asks a BinXML variant for its length to `_children` of its root node.
const FRAMES_VALUE_ROOT: usize = 8;
/// From `render_root_node` to `_children` of the root node (through `substitutions`) and of
/// the template (through `render_root_node_with_subs`), and to the first `rec`.
const FRAMES_ROOT_CHILDREN: usize = 6;
const FRAMES_TEMPLATE_CHILDREN: usize = 4;
const FRAMES_REC: usize = 2;

enum Kind {
    Eos,
    Open { name: u32 },
    CloseStart,
    CloseEmpty,
    CloseElement,
    Value { vtype: u8 },
    Attribute { name: u32 },
    CData { length: u16 },
    CharRef,
    EntityRef { name: u32 },
    PiTarget { name: u32 },
    PiData { length: u16, text: String },
    TemplateInstance,
    Substitution,
    StreamStart,
}

struct Node {
    kind: Kind,
    off: usize,
    len: usize,
    children: Vec<Node>,
    /// `find_end_of_stream()` of this node
    eos: bool,
}

impl Node {
    fn leaf(kind: Kind, off: usize, len: usize) -> Node {
        Node { kind, off, len, children: Vec::new(), eos: false }
    }
}

/// A variant value: `Evtx.Nodes.get_variant_value(buf, off, chunk, parent, vtype, length)`.
#[derive(Clone, Copy)]
struct Variant {
    off: usize,
    vtype: u8,
    length: Option<u16>,
}

const BXML: u8 = 0x21;

/// The state of one `ChunkHeader` while its records are rendered.
struct Parser<'a> {
    r: Reader<'a>,
    chunk: usize,
    strings: Option<HashSet<u32>>,
    templates: Option<HashSet<u32>>,
    template_eos: HashMap<u32, bool>,
    template_busy: HashSet<u32>,
    frames: usize,
}

impl<'a> Parser<'a> {
    fn new(buf: &'a [u8], chunk: usize) -> Self {
        Parser {
            r: Reader { b: buf },
            chunk,
            strings: None,
            templates: None,
            template_eos: HashMap::new(),
            template_busy: HashSet::new(),
            frames: FRAME_BASE,
        }
    }

    fn rel(&self, off: usize) -> i64 {
        off as i64 - self.chunk as i64
    }

    fn abs(&self, off: u32) -> i64 {
        self.chunk as i64 + off as i64
    }

    /// Fails if a call that needs `extra` more frames than the current one exceeds the limit.
    fn check(&self, extra: usize) -> Result<()> {
        if self.frames + extra > FRAME_LIMIT {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        Ok(())
    }

    /// Runs `f` with the frame depth increased by `extra`.
    fn deeper<T>(&mut self, extra: usize, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.check(extra)?;
        self.frames += extra;
        let result = f(self);
        self.frames -= extra;
        result
    }

    // -- `ChunkHeader.records`

    fn records(&mut self, raw: bool, out: &mut Out) -> Result<()> {
        let r = self.r;
        let mut off = self.chunk + 0x200;
        let mut size = r.u32(off as i64 + 4)?;
        if size > 0x10000 {
            return Ok(());
        }
        loop {
            let next = r.u32(self.chunk as i64 + 0x30)?;
            if !((off as u64) < self.chunk as u64 + next as u64 && size > 0) {
                break;
            }
            if raw {
                out.emit(r.slice(off as i64, off as i64 + size as i64).to_vec());
            } else {
                let xml = self.render_root(off + 0x18)?;
                out.emit(xml.into_bytes());
            }
            off += size as usize;
            size = r.u32(off as i64 + 4)?;
            if size > 0x10000 {
                return Ok(());
            }
        }
        Ok(())
    }

    // -- string and template tables of the chunk

    /// `ChunkHeader._load_strings`. A chain that loops makes python-evtx spin forever; here the
    /// chain ends instead (see bugs/formats2.md).
    fn load_strings(&mut self) -> Result<()> {
        if self.strings.is_none() {
            self.strings = Some(HashSet::new());
        }
        for i in 0..64i64 {
            let mut ofs = self.r.u32(self.chunk as i64 + 0x80 + 4 * i)?;
            let mut seen = HashSet::new();
            while ofs > 0 {
                if !seen.insert(ofs) {
                    break;
                }
                self.add_string(ofs)?;
                ofs = self.r.u32(self.abs(ofs))?;
            }
        }
        Ok(())
    }

    /// `ChunkHeader.add_string`; returns the length of the new `NameStringNode`.
    fn add_string(&mut self, off: u32) -> Result<usize> {
        if self.strings.is_none() {
            self.load_strings()?;
        }
        let n = self.r.u16(self.abs(off) + 6)? as usize;
        self.strings.as_mut().unwrap().insert(off);
        Ok(n * 2 + 8 + 2)
    }

    /// `ChunkHeader.strings()[off].string()`
    fn name(&mut self, off: u32) -> Result<String> {
        if self.strings.as_ref().is_none_or(|s| s.is_empty()) {
            self.load_strings()?;
        }
        if !self.strings.as_ref().unwrap().contains(&off) {
            return Err(Error::Key(off.to_string()));
        }
        let base = self.abs(off);
        let n = self.r.u16(base + 6)? as i64;
        decode_utf16(self.r.slice(base + 8, base + 8 + 2 * n))
    }

    /// `ChunkHeader._load_templates`, with the same protection against loops as for strings.
    fn load_templates(&mut self) -> Result<()> {
        if self.templates.is_none() {
            self.templates = Some(HashSet::new());
        }
        for i in 0..32i64 {
            let mut ofs = self.r.u32(self.chunk as i64 + 0x180 + 4 * i)?;
            let mut seen = HashSet::new();
            while ofs > 0 {
                if !seen.insert(ofs) {
                    break;
                }
                let token = self.r.u8(self.abs(ofs) - 10)?;
                let pointer = self.r.u32(self.abs(ofs) - 4)?;
                if token != 0x0C || pointer != ofs {
                    break;
                }
                self.add_template(ofs)?;
                ofs = self.r.u32(self.abs(ofs))?;
            }
        }
        Ok(())
    }

    fn add_template(&mut self, off: u32) -> Result<()> {
        if self.templates.is_none() {
            self.load_templates()?;
        }
        self.templates.as_mut().unwrap().insert(off);
        // a new `TemplateNode` replaces the old one, together with its memoized results
        self.template_eos.remove(&off);
        Ok(())
    }

    /// `ChunkHeader.templates()[off]`
    fn lookup_template(&mut self, off: u32) -> Result<()> {
        if self.templates.as_ref().is_none_or(|s| s.is_empty()) {
            self.load_templates()?;
        }
        if !self.templates.as_ref().unwrap().contains(&off) {
            return Err(Error::Key(off.to_string()));
        }
        Ok(())
    }

    /// `TemplateNode.find_end_of_stream()` of the template object at chunk offset `off`, which
    /// is memoized until `add_template` replaces the object. A template that contains an instance
    /// of itself recurses until Python's recursion limit.
    fn template_eos(&mut self, off: u32) -> Result<bool> {
        if let Some(&eos) = self.template_eos.get(&off) {
            return Ok(eos);
        }
        if !self.template_busy.insert(off) {
            return Err(Error::Value("maximum recursion depth exceeded".into()));
        }
        let base = self.abs(off) as usize;
        let children = self.deeper(FRAMES_TEMPLATE, |p| p.parse_children(base, 0x18, None, &[0]))?;
        self.template_busy.remove(&off);
        let eos = children.iter().any(|c| matches!(c.kind, Kind::Eos) || c.eos);
        self.template_eos.insert(off, eos);
        Ok(eos)
    }

    // -- parsing

    /// `BXmlNode._children`
    fn parse_children(&mut self, base: usize, start: usize, max: Option<usize>, ends: &[u8]) -> Result<Vec<Node>> {
        let mut ofs = start;
        let mut ret = Vec::new();
        let mut count = 0;
        loop {
            if let Some(max) = max {
                if count >= max {
                    break;
                }
            }
            count += 1;
            let at = base + ofs;
            let token = self.r.u8(at as i64)? & 0x0F;
            let child = self.parse_node(at, token)?;
            ofs += child.len;
            let stop = ends.contains(&token) || child.eos;
            ret.push(child);
            if stop {
                break;
            }
        }
        Ok(ret)
    }

    /// Inline name strings: a node defines its name when the offset lies behind the node. The
    /// constructor that adds the name needs `frames` more frames, two more when this loads the
    /// hash table of the chunk.
    fn inline_name(&mut self, off: usize, name: u32, frames: usize) -> Result<usize> {
        if name as i64 > self.rel(off) {
            self.check(frames + if self.strings.is_none() { 2 } else { 0 })?;
            self.add_string(name)
        } else {
            Ok(0)
        }
    }

    /// Constructs the node for `token` at `off` from the `_children` loop of its parent, which
    /// runs at the current frame depth.
    fn parse_node(&mut self, off: usize, token: u8) -> Result<Node> {
        let r = self.r;
        let o = off as i64;
        // frames of the deepest call in the constructor: `__init__`, then a field accessor or
        // the chain of base class constructors
        self.check(match token {
            0x01 | 0x0C => 5,
            0x05 => 8,
            0x06 | 0x07 | 0x09 | 0x0A | 0x0B => 4,
            _ => 3,
        })?;
        Ok(match token {
            0x00 => Node::leaf(Kind::Eos, off, 1),
            0x01 => {
                let flags = r.u8(o)? >> 4;
                let name = r.u32(o + 7)?;
                let mut tag = 11 + if flags & 4 != 0 { 4 } else { 0 };
                tag += self.inline_name(off, name, 6)?;
                let children = self.deeper(FRAMES_CONTAINER, |p| p.parse_children(off, tag, None, &[0x04, 0x03]))?;
                let len = tag + children.iter().map(|c| c.len).sum::<usize>();
                let eos = children.iter().any(|c| matches!(c.kind, Kind::Eos) || c.eos);
                Node { kind: Kind::Open { name }, off, len, children, eos }
            }
            0x02 => Node::leaf(Kind::CloseStart, off, 1),
            0x03 => Node::leaf(Kind::CloseEmpty, off, 1),
            0x04 => Node::leaf(Kind::CloseElement, off, 1),
            0x05 => {
                let vtype = r.u8(o + 1)?;
                let v = Variant { off: off + 2, vtype, length: None };
                // `ValueNode.length` (memoized) asks the variant
                let len = 2 + self.deeper(2, |p| p.variant_len(v))?;
                if vtype == 0 {
                    // `NullTypeNode` has no `find_end_of_stream`
                    return Err(Error::Value("'NullTypeNode' object has no attribute 'find_end_of_stream'".into()));
                }
                Node::leaf(Kind::Value { vtype }, off, len)
            }
            0x06 => {
                let name = r.u32(o + 1)?;
                let tag = 5 + self.inline_name(off, name, 6)?;
                let children = self.deeper(FRAMES_CONTAINER, |p| p.parse_children(off, tag, Some(1), &[0]))?;
                let len = tag + children.iter().map(|c| c.len).sum::<usize>();
                let eos = children.iter().any(|c| matches!(c.kind, Kind::Eos) || c.eos);
                Node { kind: Kind::Attribute { name }, off, len, children, eos }
            }
            0x07 => {
                let length = r.u16(o + 1)?;
                Node::leaf(Kind::CData { length }, off, 3 + length as usize)
            }
            0x08 => Node::leaf(Kind::CharRef, off, 3),
            0x09 | 0x0A => {
                let name = r.u32(o + 1)?;
                let len = 5 + self.inline_name(off, name, 6)?;
                let kind = if token == 0x09 { Kind::EntityRef { name } } else { Kind::PiTarget { name } };
                Node::leaf(kind, off, len)
            }
            0x0B => {
                let length = r.u16(o + 1)?;
                let text = if length > 0 {
                    decode_utf16(r.slice(o + 3, o + 3 + 2 * length as i64))?
                } else {
                    String::new()
                };
                Node::leaf(Kind::PiData { length, text }, off, 3 + 2 * length as usize)
            }
            0x0C => {
                let template = r.u32(o + 6)?;
                let mut len = 10;
                if template as i64 > self.rel(off) {
                    self.check(7)?;
                    self.add_template(template)?;
                    len += 0x18 + r.u32(self.abs(template) + 0x14)? as usize;
                }
                self.lookup_template(template)?;
                let eos = self.template_eos(template)?;
                Node { kind: Kind::TemplateInstance, off, len, children: Vec::new(), eos }
            }
            0x0D | 0x0E => Node::leaf(Kind::Substitution, off, 4),
            _ => Node::leaf(Kind::StreamStart, off, 4),
        })
    }

    /// The length of a variant, including the reads that its constructor does.
    fn variant_len(&mut self, v: Variant) -> Result<usize> {
        let r = self.r;
        let o = v.off as i64;
        Ok(match v.vtype {
            0x00 => v.length.unwrap_or(0) as usize,
            0x01 => match v.length {
                None => 2 + 2 * r.u16(o)? as usize,
                Some(l) => l as usize,
            },
            0x02 | 0x81 => match v.length {
                None => 2 + r.u16(o)? as usize,
                Some(l) => l as usize,
            },
            0x03 | 0x04 => 1,
            0x05 | 0x06 => 2,
            0x07 | 0x08 | 0x0B | 0x0D | 0x14 => 4,
            0x09 | 0x0A | 0x0C | 0x11 | 0x15 => 8,
            0x0E => match v.length {
                None => 4 + r.u32(o)? as usize,
                Some(l) => l as usize,
            },
            0x0F | 0x12 => 16,
            0x10 => v.length.map(|l| l as usize).unwrap_or(8),
            0x13 => 8 + 4 * r.u8(o + 1)? as usize,
            BXML => match v.length {
                Some(l) if l != 0 => l as usize,
                _ => self.deeper(FRAMES_VALUE_ROOT, |p| p.root_length(v.off))?,
            },
            t => return Err(Error::Key(t.to_string())),
        })
    }

    /// `VariantTypeNode.string()`
    fn variant_string(&mut self, v: Variant) -> Result<String> {
        let r = self.r;
        let o = v.off as i64;
        let strip = |s: String| s.trim_end_matches('\0').to_string();
        Ok(match v.vtype {
            0x00 | BXML => String::new(),
            0x01 => {
                let (start, n) = match v.length {
                    None => (o + 2, r.u16(o)? as i64),
                    Some(l) => (o, l as i64 / 2),
                };
                strip(decode_utf16(r.slice(start, start + 2 * n))?)
            }
            0x02 => {
                let (start, n) = match v.length {
                    None => (o + 2, r.u16(o)? as usize),
                    Some(l) => (o, l as usize),
                };
                let data = r.binary(start, n)?;
                if let Some(p) = data.iter().position(|b| *b >= 0x80) {
                    return Err(Error::Value(format!(
                        "'ascii' codec can't decode byte {:#04x} in position {}: ordinal not in range(128)",
                        data[p], p
                    )));
                }
                strip(data.iter().map(|b| *b as char).collect())
            }
            0x03 => (r.u8(o)? as i8).to_string(),
            0x04 => r.u8(o)?.to_string(),
            0x05 => (r.u16(o)? as i16).to_string(),
            0x06 => r.u16(o)?.to_string(),
            0x07 => (r.u32(o)? as i32).to_string(),
            0x08 => r.u32(o)?.to_string(),
            0x09 => (r.u64(o)? as i64).to_string(),
            0x0A => r.u64(o)?.to_string(),
            0x0B => float_repr(f32::from_bits(r.u32(o)?) as f64),
            0x0C => float_repr(f64::from_bits(r.u64(o)?)),
            0x0D => if (r.u32(o)? as i32) > 0 { "True" } else { "False" }.to_string(),
            0x0E => {
                let (start, n) = match v.length {
                    None => (o + 4, r.u32(o)? as usize),
                    Some(l) => (o, l as usize),
                };
                base64(r.binary(start, n)?)
            }
            0x0F => {
                let h = r.slice(o, o + 16);
                if h.len() < 16 {
                    return Err(Error::Index("list index out of range".into()));
                }
                format!(
                    "{{{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
                    h[3], h[2], h[1], h[0], h[5], h[4], h[7], h[6], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]
                )
            }
            0x10 => {
                if v.length == Some(4) {
                    r.u32(o)?.to_string()
                } else {
                    r.u64(o)?.to_string()
                }
            }
            0x11 => filetime_string(r.u64(o)?),
            0x12 => {
                let s = r.at(o, 16)?;
                let p: Vec<i64> = s.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]]) as i64).collect();
                let (y, mo, d, h, mi, sec, us) = (p[0], p[1], p[3], p[4], p[5], p[6], p[7]);
                if !(1..=9999).contains(&y) {
                    return Err(Error::Value(format!("year {} is out of range", y)));
                }
                if !(1..=12).contains(&mo) {
                    return Err(Error::Value("month must be in 1..12".into()));
                }
                if d < 1 || d > days_in_month(y, mo) {
                    return Err(Error::Value("day is out of range for month".into()));
                }
                if h > 23 || mi > 59 || sec > 59 {
                    return Err(Error::Value("hour, minute or second out of range".into()));
                }
                isoformat(y, mo, d, h, mi, sec, us)
            }
            0x13 => {
                let version = r.u8(o)?;
                let n = r.u8(o + 1)?;
                let a = r.at(o + 2, 4)?;
                let high = u32::from_be_bytes(a.try_into().unwrap()) as u64;
                let a = r.at(o + 6, 2)?;
                let low = u16::from_be_bytes([a[0], a[1]]) as u64;
                let mut s = format!("S-{}-{}", version, (high << 16) ^ low);
                for i in 0..n as i64 {
                    s.push_str(&format!("-{}", r.u32(o + 8 + 4 * i)?));
                }
                s
            }
            0x14 | 0x15 => {
                let n = if v.vtype == 0x14 { 4 } else { 8 };
                let b = r.binary(o, n)?;
                let mut s = String::from("0x");
                for x in b.iter().rev() {
                    s.push_str(&format!("{:02x}", x));
                }
                s
            }
            0x81 => {
                let (start, n) = match v.length {
                    None => (o + 2, r.u16(o)? as usize),
                    Some(l) => (o, l as usize),
                };
                wstring_array(r.binary(start, n)?)?
            }
            t => return Err(Error::Key(t.to_string())),
        })
    }

    // -- root nodes

    /// `RootNode.length()`
    fn root_length(&mut self, off: usize) -> Result<usize> {
        let children = self.parse_children(off, 0, None, &[0])?;
        let mut ofs = children.iter().map(|c| c.len).sum::<usize>();
        let count = self.r.u32((off + ofs) as i64)?;
        ofs += 4;
        let mut ret = ofs;
        for _ in 0..count {
            let size = self.r.u16((off + ofs) as i64)? as usize;
            ret += size + 4;
            ofs += 4;
        }
        Ok(ret)
    }

    /// `RootNode.substitutions()`
    fn substitutions(&mut self, off: usize) -> Result<Vec<Variant>> {
        let children = self.deeper(FRAMES_ROOT_CHILDREN, |p| p.parse_children(off, 0, None, &[0]))?;
        let mut ofs = children.iter().map(|c| c.len).sum::<usize>();
        let count = self.r.u32((off + ofs) as i64)?;
        ofs += 4;
        let mut decls = Vec::new();
        for _ in 0..count {
            let size = self.r.u16((off + ofs) as i64)?;
            let vtype = self.r.u8((off + ofs + 2) as i64)?;
            decls.push((size, vtype));
            ofs += 4;
        }
        let mut subs = Vec::with_capacity(decls.len());
        for (size, vtype) in decls {
            let v = Variant { off: off + ofs, vtype, length: Some(size) };
            let len = self.deeper(2, |p| p.variant_len(v))?;
            if (size as i64 - len as i64).abs() > 4 {
                return Err(Error::Value("Parse Exception(Invalid substitution value size)".into()));
            }
            subs.push(v);
            ofs += size as usize;
        }
        Ok(subs)
    }

    /// `render_root_node`, running at the current frame depth.
    fn render_root(&mut self, off: usize) -> Result<String> {
        self.check(0)?;
        let subs = self.substitutions(off)?;
        // `RootNode.template_instance()` and `RootNode.template()`
        let r = self.r;
        let mut ti = off;
        if r.u8(off as i64)? & 0x0F == 0x0F {
            ti += 4;
        }
        let template = r.u32(ti as i64 + 6)?;
        if template as i64 > self.rel(ti) {
            self.add_template(template)?;
            r.u32(self.abs(template) + 0x14)?;
        }
        let base = self.abs(template) as usize;
        let children = self.deeper(FRAMES_TEMPLATE_CHILDREN, |p| p.parse_children(base, 0x18, None, &[0]))?;
        let mut acc = String::new();
        self.deeper(FRAMES_REC, |p| {
            for c in &children {
                p.rec(c, &subs, &mut acc)?;
            }
            Ok(())
        })?;
        Ok(acc)
    }

    /// `render_root_node_with_subs.rec`
    fn rec(&mut self, node: &Node, subs: &[Variant], acc: &mut String) -> Result<()> {
        self.check(0)?;
        let r = self.r;
        let o = node.off as i64;
        match &node.kind {
            Kind::Open { name } => {
                let tag = self.name(*name)?;
                acc.push('<');
                acc.push_str(&tag);
                for child in &node.children {
                    if let Kind::Attribute { name } = child.kind {
                        let attr = self.name(name)?;
                        acc.push(' ');
                        acc.push_str(validate_name(&attr)?);
                        acc.push_str("=\"");
                        self.deeper(1, |p| p.rec(&child.children[0], subs, acc))?;
                        acc.push('"');
                    }
                }
                acc.push('>');
                self.deeper(1, |p| {
                    for child in &node.children {
                        p.rec(child, subs, acc)?;
                    }
                    Ok(())
                })?;
                acc.push_str("</");
                acc.push_str(validate_name(&tag)?);
                acc.push_str(">\n");
            }
            Kind::Value { vtype } => {
                let s = self.variant_string(Variant { off: node.off + 2, vtype: *vtype, length: None })?;
                escape_value(&s, acc);
            }
            Kind::CData { length } => {
                let n = *length as i64 - 2;
                let text = decode_utf16(r.slice(o + 3, o + 3 + 2 * n))?;
                acc.push_str("<![CDATA[");
                escape_value(&text, acc);
                acc.push_str("]]>");
            }
            Kind::EntityRef { name } => {
                let s = format!("&{};", self.name(*name)?);
                escape_value(&s, acc);
            }
            Kind::PiTarget { name } => {
                let s = format!("<?{}", self.name(*name)?);
                escape_value(&s, acc);
            }
            Kind::PiData { length, text } => {
                let s = if *length > 0 { format!(" {}?>", text) } else { "?>".to_string() };
                escape_value(&s, acc);
            }
            Kind::TemplateInstance => {
                return Err(Error::Value("TemplateInstanceNode".into()));
            }
            Kind::Substitution => {
                let index = r.u16(o + 1)? as usize;
                let Some(&sub) = subs.get(index) else {
                    return Err(Error::Index("list index out of range".into()));
                };
                if sub.vtype == BXML {
                    let s = self.deeper(1, |p| p.render_root(sub.off))?;
                    acc.push_str(&s);
                } else {
                    let s = self.variant_string(sub)?;
                    escape_value(&s, acc);
                }
            }
            Kind::Eos
            | Kind::CloseStart
            | Kind::CloseEmpty
            | Kind::CloseElement
            | Kind::Attribute { .. }
            | Kind::CharRef
            | Kind::StreamStart => {}
        }
        Ok(())
    }
}

/// `WstringArrayTypeNode.string()`, including its oddities: the search for the next string is
/// not anchored, but the consumed part is counted from the start of the remaining data. When
/// nothing can be consumed, python-evtx loops forever; here that is an error (see
/// bugs/formats2.md).
fn wstring_array(binary: &[u8]) -> Result<String> {
    let mut b = binary;
    let mut acc = String::new();
    while !b.is_empty() {
        let mut progress = false;
        // re.search(b"((?:[^\x00].)+)", binary)
        let pair = |b: &[u8], i: usize| i + 1 < b.len() && b[i] != 0 && b[i + 1] != b'\n';
        if let Some(i) = (0..b.len()).find(|&i| pair(b, i)) {
            let mut j = i + 2;
            while pair(b, j) {
                j += 2;
            }
            let frag = &b[i..j];
            acc.push_str("<string>");
            acc.push_str(&decode_utf16(frag)?);
            acc.push_str("</string>\n");
            b = &b[(frag.len() + 2).min(b.len())..];
            progress = true;
            if b.is_empty() {
                break;
            }
        }
        let nul = b.iter().take_while(|x| **x == 0).count();
        if nul % 2 != 0 {
            return Err(Error::Value("Parse Exception(Error parsing uneven substring of NULLs)".into()));
        }
        for _ in 0..nul / 2 {
            acc.push_str("<string></string>\n");
        }
        if nul == 0 && !progress {
            return Err(Error::Value("python-evtx does not terminate on this string array".into()));
        }
        b = &b[nul..];
    }
    Ok(acc)
}
