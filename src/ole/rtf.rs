//! Port of `refinery.lib.ole.rtf`: RTF objects and info.
//!
//! The reference ports the RTF parser of `oletools.rtfobj` and the OLE 1.0 structures of
//! `oletools.oleobj`. [`RtfParser`] is the generic state machine; the specialized parsers are
//! handlers for its events: [`RtfObjParser`] collects the embedded objects and
//! [`RtfInfoParser`] the metadata of the `\info` group.
#![cfg(any(not(office_only), office_rtf))]

use crate::extract::date::DateTime;

/// The descriptions of class identifiers that occur in exploits.
pub const KNOWN_CLSIDS: &[(&str, &str)] = &[
    ("00000300-0000-0000-C000-000000000046", "StdOleLink (CVE-2017-0199, CVE-2017-8570, CVE-2017-8759, CVE-2018-8174)"),
    ("00000303-0000-0000-C000-000000000046", "File Moniker (CVE-2017-0199, CVE-2017-8570)"),
    ("00000309-0000-0000-C000-000000000046", "Composite Moniker (CVE-2017-8570)"),
    ("00020C01-0000-0000-C000-000000000046", "OLE Package Object"),
    ("00021700-0000-0000-C000-000000000046", "Microsoft Equation 2.0 (CVE-2017-11882, CVE-2018-0802)"),
    ("00022601-0000-0000-C000-000000000046", "OLE Package Object"),
    ("0002CE02-0000-0000-C000-000000000046", "Microsoft Equation 3.0 (CVE-2017-11882, CVE-2018-0802)"),
    ("0003000B-0000-0000-C000-000000000046", "Microsoft Equation (CVE-2017-11882, CVE-2018-0802)"),
    ("0003000C-0000-0000-C000-000000000046", "OLE Package Object"),
    ("0003000E-0000-0000-C000-000000000046", "OLE Package Object"),
    ("0004A6B0-0000-0000-C000-000000000046", "Microsoft Equation 2.0 (CVE-2017-11882, CVE-2018-0802)"),
    ("3050F4D8-98B5-11CF-BB82-00AA00BDCE0B", "HTML Application (CVE-2017-0199)"),
    ("79EAC9E0-BAF9-11CE-8C82-00AA004BA90B", "URL Moniker (CVE-2017-0199, CVE-2017-8570, CVE-2018-8174)"),
    ("D27CDB6E-AE6D-11CF-96B8-444553540000", "Shockwave Flash Object"),
    ("ECABB0C7-7F19-11D2-978E-0000F8757E2A", "SOAP Moniker (CVE-2017-8759)"),
    ("F20DA720-C02F-11CE-927B-0800095AE340", "OLE Package Object"),
    ("F4754C9B-64F5-4B40-8AF4-679732AC0607", "Microsoft Word Document (Word.Document.12)"),
];

/// The control words that start a destination.
pub const DESTINATION_CONTROL_WORDS: &[&str] = &[
    "aftncn", "aftnsep", "aftnsepc", "annotation", "atnauthor", "atndate", "atnid", "atnparent", "atnref",
    "atrfend", "atrfstart", "author", "background", "bkmkend", "bkmkstart", "blipuid", "buptim", "category",
    "colorschememapping", "colortbl", "comment", "company", "creatim", "datafield", "datastore", "defchp",
    "defpap", "do", "doccomm", "docvar", "dptxbxtext", "ebcend", "ebcstart", "factoidname", "falt", "fchars",
    "ffdeftext", "ffentrymcr", "ffexitmcr", "ffformat", "ffhelptext", "ffl", "ffname", "ffstattext", "field",
    "file", "filetbl", "fldinst", "fldrslt", "fldtype", "fontemb", "fonttbl", "footer", "footerf", "footerl",
    "footerr", "footnote", "formfield", "ftncn", "ftnsep", "ftnsepc", "g", "generator", "gridtbl", "header",
    "headerf", "headerl", "headerr", "hl", "hlfr", "hlinkbase", "hlloc", "hlsrc", "hsv", "info", "keywords",
    "latentstyles", "lchars", "levelnumbers", "leveltext", "lfolevel", "linkval", "list", "listlevel",
    "listname", "listoverride", "listoverridetable", "listpicture", "liststylename", "listtable", "listtext",
    "lsdlockedexcept", "macc", "maccPr", "mailmerge", "malnScr", "manager", "margPr", "mbar", "mbarPr",
    "mbaseJc", "mbegChr", "mborderBox", "mborderBoxPr", "mbox", "mboxPr", "mchr", "mcount", "mctrlPr", "md",
    "mdeg", "mdegHide", "mden", "mdiff", "mdPr", "me", "mendChr", "meqArr", "meqArrPr", "mf", "mfName", "mfPr",
    "mfunc", "mfuncPr", "mgroupChr", "mgroupChrPr", "mgrow", "mhideBot", "mhideLeft", "mhideRight", "mhideTop",
    "mlim", "mlimLoc", "mlimLow", "mlimLowPr", "mlimUpp", "mlimUppPr", "mm", "mmaddfieldname", "mmathPict",
    "mmaxDist", "mmc", "mmcJc", "mmconnectstr", "mmconnectstrdata", "mmcPr", "mmcs", "mmdatasource",
    "mmheadersource", "mmmailsubject", "mmodso", "mmodsofilter", "mmodsofldmpdata", "mmodsomappedname",
    "mmodsoname", "mmodsorecipdata", "mmodsosort", "mmodsosrc", "mmodsotable", "mmodsoudl", "mmodsoudldata",
    "mmodsouniquetag", "mmPr", "mmquery", "mmr", "mnary", "mnaryPr", "mnoBreak", "mnum", "mobjDist", "moMath",
    "moMathPara", "moMathParaPr", "mopEmu", "mphant", "mphantPr", "mplcHide", "mpos", "mr", "mrad", "mradPr",
    "mrPr", "msepChr", "mshow", "mshp", "msPre", "msPrePr", "msSub", "msSubPr", "msSubSup", "msSubSupPr",
    "msSup", "msSupPr", "mstrikeBLTR", "mstrikeH", "mstrikeTLBR", "mstrikeV", "msub", "msubHide", "msup",
    "msupHide", "mtransp", "mtype", "mvertJc", "mvfmf", "mvfml", "mvtof", "mvtol", "mzeroAsc", "mzeroDesc",
    "mzeroWid", "nesttableprops", "nonesttables", "objalias", "objclass", "objdata", "object", "objname",
    "objsect", "oldcprops", "oldpprops", "oldsprops", "oldtprops", "oleclsid", "operator", "panose",
    "password", "passwordhash", "pgp", "pgptbl", "picprop", "pict", "pn", "pnseclvl", "pntext", "pntxta",
    "pntxtb", "printim", "propname", "protend", "protstart", "protusertbl", "result", "revtbl", "revtim", "rxe",
    "shp", "shpgrp", "shpinst", "shppict", "shprslt", "shptxt", "sn", "sp", "staticval", "stylesheet",
    "subject", "sv", "svb", "tc", "template", "themedata", "title", "txe", "ud", "upr", "userprops",
    "wgrffmtfilter", "windowcaption", "writereservation", "writereservhash", "xe", "xform", "xmlattrname",
    "xmlattrvalue", "xmlclose", "xmlname", "xmlnstbl", "xmlopen", "margSz", "pnaiu", "pnaiud",
];

fn is_destination_word(cword: &[u8]) -> bool {
    use std::collections::HashSet;
    use std::sync::OnceLock;
    static SET: OnceLock<HashSet<&'static [u8]>> = OnceLock::new();
    SET.get_or_init(|| DESTINATION_CONTROL_WORDS.iter().map(|w| w.as_bytes()).collect()).contains(cword)
}

/// The format identifier of an OLE 1.0 object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OleType {
    Linked = 1,
    Embedded = 2,
}

impl OleType {
    /// The name of the member of the Python enumeration `TYPE`.
    pub fn name(self) -> &'static str {
        match self {
            OleType::Linked => "LINKED",
            OleType::Embedded => "EMBEDDED",
        }
    }
}

/// The reader of the reference for these structures: reads past the end are truncated, while
/// integers that do not fit raise `EOF`.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

struct Eof;

impl<'a> Reader<'a> {
    fn u16(&mut self) -> Result<u16, Eof> {
        let b = self.data.get(self.pos..self.pos + 2).ok_or(Eof)?;
        self.pos += 2;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, Eof> {
        let b = self.data.get(self.pos..self.pos + 4).ok_or(Eof)?;
        self.pos += 4;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read(&mut self, size: Option<usize>) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        let end = match size {
            Some(n) => start.saturating_add(n).min(self.data.len()),
            None => self.data.len(),
        };
        self.pos = end;
        &self.data[start..end]
    }

    fn length_prefixed(&mut self) -> Result<&'a [u8], Eof> {
        let n = self.u32()? as usize;
        Ok(self.read(Some(n)))
    }

    fn c_string(&mut self) -> Result<String, Eof> {
        let rest = &self.data[self.pos.min(self.data.len())..];
        let n = rest.iter().position(|b| *b == 0).ok_or(Eof)?;
        self.pos += n + 1;
        Ok(rest[..n].iter().map(|b| *b as char).collect())
    }
}

/// An OLE 1.0 object (MS-OLEDS 2.2).
pub struct OleObject<'a> {
    pub ole_version: u32,
    pub format_id: OleType,
    pub class_name: &'a [u8],
    pub topic_name: &'a [u8],
    pub item_name: &'a [u8],
    pub data_size: Option<u32>,
    pub data: &'a [u8],
    pub extra_data: &'a [u8],
}

fn strip_last(data: &[u8]) -> &[u8] {
    &data[..data.len().saturating_sub(1)]
}

impl<'a> OleObject<'a> {
    /// Parses the object; `None` where the reference raises an exception.
    pub fn parse(data: &'a [u8]) -> Option<OleObject<'a>> {
        let mut r = Reader { data, pos: 0 };
        let ole_version = r.u32().ok()?;
        let format_id = match r.u32().ok()? {
            1 => OleType::Linked,
            2 => OleType::Embedded,
            _ => return None,
        };
        let class_name = strip_last(r.length_prefixed().ok()?);
        let topic_name = strip_last(r.length_prefixed().ok()?);
        let item_name = strip_last(r.length_prefixed().ok()?);
        let (data_size, body, extra_data): (Option<u32>, &[u8], &[u8]) = if format_id == OleType::Embedded {
            let size = r.u32().ok()?;
            let body = r.read(Some(size as usize));
            (Some(size), body, r.read(None))
        } else {
            (None, &[], &[])
        };
        Some(OleObject { ole_version, format_id, class_name, topic_name, item_name, data_size, data: body, extra_data })
    }
}

/// An OLE package (native stream): the embedded file name, paths and payload.
pub struct OleNativeStream<'a> {
    pub filename: String,
    pub src_path: String,
    pub temp_path: String,
    pub actual_size: u32,
    pub data: Option<&'a [u8]>,
    pub is_link: bool,
}

impl<'a> OleNativeStream<'a> {
    /// Parses the stream; `None` where the reference raises an exception.
    pub fn parse(data: &'a [u8], package: bool) -> Option<OleNativeStream<'a>> {
        let mut r = Reader { data, pos: 0 };
        if !package {
            r.u32().ok()?;
        }
        r.u16().ok()?;
        let filename = r.c_string().ok()?;
        let src_path = r.c_string().ok()?;
        r.u32().ok()?;
        r.u32().ok()?;
        let temp_path = r.c_string().ok()?;
        let (actual_size, data, is_link) = match r.u32() {
            Ok(size) => (size, Some(r.read(Some(size as usize))), false),
            Err(Eof) => (0, None, true),
        };
        Some(OleNativeStream { filename, src_path, temp_path, actual_size, data, is_link })
    }
}

/// An object embedded in an RTF document, with parsed OLE metadata when available.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RtfObject {
    pub start: usize,
    pub end: usize,
    pub hexdata: Vec<u8>,
    pub rawdata: Vec<u8>,
    pub is_ole: bool,
    pub oledata: Option<Vec<u8>>,
    pub oledata_size: Option<u32>,
    pub format_id: Option<OleType>,
    pub class_name: Option<Vec<u8>>,
    pub is_package: bool,
    pub olepkgdata: Option<Vec<u8>>,
    pub filename: Option<String>,
    pub src_path: Option<String>,
    pub temp_path: Option<String>,
    pub clsid: Option<String>,
    pub clsid_desc: Option<String>,
}

/// A destination: a named group that accumulates data.
#[derive(Clone, Debug, Default)]
pub struct Destination {
    pub cword: Option<Vec<u8>>,
    pub data: Vec<u8>,
    pub start: usize,
    pub end: usize,
    pub group_level: i64,
}

/// The state of [`RtfParser`] that the handlers see and may change.
pub struct ParserState<'a> {
    pub data: &'a [u8],
    pub index: usize,
    pub group_level: i64,
    /// Every destination that was ever opened; the others refer to it by index.
    pub arena: Vec<Destination>,
    /// The stack of open destinations, `destinations` in Python.
    pub stack: Vec<usize>,
    /// The current destination; it stays the last one closed when the stack runs empty.
    pub current: usize,
}

impl ParserState<'_> {
    pub fn current(&self) -> &Destination {
        &self.arena[self.current]
    }

    pub fn current_mut(&mut self) -> &mut Destination {
        &mut self.arena[self.current]
    }
}

/// The events of the parser; the default handlers do nothing.
pub trait RtfHandler {
    fn open_destination(&mut self, _state: &mut ParserState, _destination: usize) {}
    fn close_destination(&mut self, _state: &mut ParserState, _destination: usize) {}
    fn control_word(&mut self, _state: &mut ParserState, _cword: &[u8], _param: Option<&[u8]>) {}
    fn control_symbol(&mut self, _state: &mut ParserState, _matched: &[u8]) {}
    fn bin_data(&mut self, _state: &mut ParserState, _data: &[u8]) {}
}

/// The match of `\\([a-zA-Z]{1,250})(?:(-?\d+)(?=[^0-9])|(?=[^a-zA-Z0-9])|$)` at `index`: the
/// length of the match, the word and the parameter.
type ControlWord<'a> = (usize, &'a [u8], Option<&'a [u8]>);

fn match_control_word(data: &[u8], index: usize) -> Option<ControlWord<'_>> {
    if data.get(index) != Some(&b'\\') {
        return None;
    }
    let start = index + 1;
    let letters = data[start..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
    if letters == 0 || letters > 250 {
        // A longer word fails: after any number of letters up to 250, a letter follows.
        return None;
    }
    let word = &data[start..start + letters];
    let p = start + letters;
    let digits_from = |q: usize| data[q.min(data.len())..].iter().take_while(|b| b.is_ascii_digit()).count();
    match data.get(p) {
        None => Some((1 + letters, word, None)),
        Some(b'-') => {
            let n = digits_from(p + 1);
            if n > 0 && p + 1 + n < data.len() {
                Some((2 + letters + n, word, Some(&data[p..p + 1 + n])))
            } else {
                Some((1 + letters, word, None))
            }
        }
        Some(c) if c.is_ascii_digit() => {
            let n = digits_from(p);
            if p + n < data.len() {
                Some((1 + letters + n, word, Some(&data[p..p + n])))
            } else {
                // Digits up to the end: neither the lookahead nor `$` can match.
                None
            }
        }
        Some(c) if c.is_ascii_alphanumeric() => None,
        Some(_) => Some((1 + letters, word, None)),
    }
}

/// Python's `int()` of a control word parameter, saturated to the range of `i64`. Python raises
/// for more than 4300 digits; the port does not (bugs/office-rtf.md, 2).
pub fn parse_param(param: &[u8]) -> i64 {
    let (negative, digits) = match param.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, param),
    };
    let mut value: i64 = 0;
    for d in digits {
        value = value.saturating_mul(10).saturating_add((d - b'0') as i64);
    }
    if negative {
        -value
    } else {
        value
    }
}

/// The generic RTF parser: a state machine that tracks groups, destinations, control words,
/// control symbols, binary data and text, and handles malformed RTF like MS Word.
pub struct RtfParser;

impl RtfParser {
    /// Parses the data and reports the events to the handler; returns the final state.
    pub fn parse<'a, H: RtfHandler>(data: &'a [u8], handler: &mut H) -> ParserState<'a> {
        let mut s = ParserState {
            data,
            index: 0,
            group_level: 0,
            arena: vec![Destination::default()],
            stack: vec![0],
            current: 0,
        };
        let n = data.len();
        while s.index < n {
            let byte = data[s.index];
            if byte == b'{' {
                s.group_level += 1;
                s.index += 1;
                continue;
            }
            if byte == b'}' {
                close_group(&mut s, handler);
                s.index += 1;
                continue;
            }
            if byte == b'\\' {
                if let Some((length, cword, param)) = match_control_word(data, s.index) {
                    if is_destination_word(cword) {
                        open_destination(&mut s, handler, cword, length);
                    }
                    handler.control_word(&mut s, cword, param);
                    s.index += length;
                    if cword == b"bin" {
                        let binlen = param.map(parse_param).unwrap_or(0).max(0) as usize;
                        let mut index = s.index;
                        if data.get(index) == Some(&b' ') {
                            index += 1;
                        }
                        let start = index.min(n);
                        let end = index.saturating_add(binlen);
                        let bindata = &data[start..end.min(n)];
                        s.index = end;
                        handler.bin_data(&mut s, bindata);
                    }
                    continue;
                }
                if let Some(&c) = data.get(s.index + 1) {
                    if !c.is_ascii_alphabetic() {
                        let index = s.index;
                        handler.control_symbol(&mut s, &data[index..index + 2]);
                        s.index += 2;
                        continue;
                    }
                }
            }
            let text = data[s.index..].iter().take_while(|b| !matches!(b, b'{' | b'}' | b'\\')).count();
            if text > 0 {
                let t = &data[s.index..s.index + text];
                s.current_mut().data.extend_from_slice(t);
                s.index += text;
                continue;
            }
            s.index += 1;
        }
        while s.group_level > 0 {
            close_group(&mut s, handler);
        }
        s
    }
}

fn close_group<H: RtfHandler>(s: &mut ParserState, handler: &mut H) {
    if s.group_level == s.current().group_level {
        close_destination(s, handler);
    }
    s.group_level -= 1;
}

fn open_destination<H: RtfHandler>(s: &mut ParserState, handler: &mut H, cword: &[u8], length: usize) {
    if s.current().group_level == s.group_level {
        close_destination(s, handler);
    }
    let dest = Destination {
        cword: Some(cword.to_vec()),
        data: Vec::new(),
        start: s.index + length,
        end: 0,
        group_level: s.group_level,
    };
    s.arena.push(dest);
    let id = s.arena.len() - 1;
    s.stack.push(id);
    s.current = id;
    handler.open_destination(s, id);
}

fn close_destination<H: RtfHandler>(s: &mut ParserState, handler: &mut H) {
    let current = s.current;
    s.arena[current].end = s.index;
    handler.close_destination(s, current);
    s.stack.pop();
    if let Some(&last) = s.stack.last() {
        s.current = last;
    }
}

fn is_non_hex(b: &u8) -> bool {
    !b.is_ascii_hexdigit()
}

fn hex_value(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

/// The class identifier of the root entry of OLE2 data and its description, if known.
#[cfg(any(not(office_only), office_olefile))]
fn extract_clsid(oledata: &[u8]) -> Option<(String, Option<String>)> {
    use crate::ole::file::{is_ole_file, OleFile};
    if !is_ole_file(oledata) {
        return None;
    }
    let ole = OleFile::new(oledata).ok()?;
    let raw = ole.getclsid("/").ok()?;
    if raw.is_empty() {
        return None;
    }
    let upper = raw.to_uppercase();
    let desc = KNOWN_CLSIDS.iter().find(|(k, _)| *k == upper).map(|(_, d)| d.to_string());
    Some((raw, desc))
}

#[cfg(not(any(not(office_only), office_olefile)))]
fn extract_clsid(_oledata: &[u8]) -> Option<(String, Option<String>)> {
    None
}

/// The parser that extracts embedded OLE objects from RTF documents.
#[derive(Default)]
pub struct RtfObjParser {
    pub objects: Vec<RtfObject>,
}

impl RtfObjParser {
    pub fn new(data: &[u8]) -> RtfObjParser {
        let mut parser = RtfObjParser::default();
        RtfParser::parse(data, &mut parser);
        parser
    }
}

fn is_objdata(d: &Destination) -> bool {
    d.cword.as_deref() == Some(b"objdata")
}

impl RtfHandler for RtfObjParser {
    fn close_destination(&mut self, state: &mut ParserState, destination: usize) {
        let destination = &state.arena[destination];
        if !is_objdata(destination) {
            return;
        }
        let mut obj = RtfObject { start: destination.start, end: destination.end, ..Default::default() };
        let mut hexdata: Vec<u8> = destination.data.iter().copied().filter(|b| !is_non_hex(b)).collect();
        if hexdata.len() & 1 != 0 {
            hexdata.pop();
        }
        let rawdata: Vec<u8> = hexdata.chunks(2).map(|p| hex_value(p[0]) << 4 | hex_value(p[1])).collect();
        obj.hexdata = hexdata;
        if let Some(ole) = OleObject::parse(&rawdata) {
            obj.format_id = Some(ole.format_id);
            obj.class_name = Some(ole.class_name.to_vec());
            obj.oledata_size = ole.data_size;
            obj.oledata = Some(ole.data.to_vec());
            obj.is_ole = true;
            if !ole.class_name.is_empty() && ole.class_name.eq_ignore_ascii_case(b"package") {
                if let Some(pkg) = OleNativeStream::parse(ole.data, true) {
                    obj.filename = Some(pkg.filename);
                    obj.src_path = Some(pkg.src_path);
                    obj.temp_path = Some(pkg.temp_path);
                    obj.olepkgdata = pkg.data.map(<[u8]>::to_vec);
                    obj.is_package = true;
                }
            } else if !ole.data.is_empty() {
                if let Some((clsid, desc)) = extract_clsid(ole.data) {
                    obj.clsid = Some(clsid);
                    obj.clsid_desc = desc;
                }
            }
        }
        obj.rawdata = rawdata;
        self.objects.push(obj);
    }

    fn bin_data(&mut self, state: &mut ParserState, data: &[u8]) {
        if is_objdata(state.current()) {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let target = &mut state.current_mut().data;
            for b in data {
                target.push(HEX[(b >> 4) as usize]);
                target.push(HEX[(b & 15) as usize]);
            }
        }
    }

    fn control_symbol(&mut self, state: &mut ParserState, matched: &[u8]) {
        if matched[1] != b'\'' {
            return;
        }
        // MS Word hex escape: the two bytes that follow are skipped, whatever they are.
        state.index += 2;
        if is_objdata(state.current()) {
            // MS Word drops the last digit if the number of hex digits so far is odd.
            let target = &mut state.current_mut().data;
            target.retain(|b| !is_non_hex(b));
            if target.len() & 1 != 0 {
                target.pop();
            }
        }
    }
}

/// A value of the metadata that [`RtfInfoParser`] harvests.
#[derive(Clone, Debug, PartialEq)]
pub enum InfoValue {
    Text(String),
    Date(DateTime),
    Int(i64),
}

const INFO_TEXT_FIELDS: &[(&str, &str)] = &[
    ("title", "title"),
    ("subject", "subject"),
    ("author", "author"),
    ("manager", "manager"),
    ("company", "company"),
    ("operator", "operator"),
    ("category", "category"),
    ("keywords", "keywords"),
    ("doccomm", "comments"),
    ("hlinkbase", "hyperlink_base"),
];

const INFO_DATE_FIELDS: &[(&str, &str)] =
    &[("creatim", "create_time"), ("revtim", "last_saved_time"), ("printim", "last_printed"), ("buptim", "backup_time")];

const INFO_COUNT_FIELDS: &[(&str, &str)] = &[
    ("nofpages", "num_pages"),
    ("nofwords", "num_words"),
    ("nofchars", "num_chars"),
    ("nofcharsws", "num_chars_ws"),
    ("edmins", "total_edit_time"),
    ("vern", "internal_version"),
    ("version", "version"),
];

const INFO_DATE_PARTS: &[&str] = &["yr", "mo", "dy", "hr", "min", "sec"];

fn lookup(table: &[(&str, &'static str)], key: &[u8]) -> Option<&'static str> {
    table.iter().find(|(k, _)| k.as_bytes() == key).map(|(_, v)| *v)
}

/// `str.strip()` without arguments: Unicode white space, which in Latin-1 includes the bytes
/// 0x1C to 0x1F, 0x85 and 0xA0.
fn py_strip(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

/// The parser that harvests the metadata of the `\info` destination: text fields, timestamps and
/// counts. `info` keeps the insertion order of the Python dictionary.
#[derive(Default)]
pub struct RtfInfoParser {
    pub info: Vec<(String, InfoValue)>,
    collecting: bool,
    date_parts: [Option<i64>; 6],
}

impl RtfInfoParser {
    pub fn new(data: &[u8]) -> RtfInfoParser {
        let mut parser = RtfInfoParser::default();
        RtfParser::parse(data, &mut parser);
        parser
    }

    /// The value of a metadata field.
    pub fn get(&self, name: &str) -> Option<&InfoValue> {
        self.info.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn set(&mut self, name: &str, value: InfoValue) {
        match self.info.iter_mut().find(|(k, _)| k == name) {
            Some(entry) => entry.1 = value,
            None => self.info.push((name.to_string(), value)),
        }
    }

    fn assemble_date(&self) -> Option<DateTime> {
        let [year, month, day, hour, minute, second] = self.date_parts;
        let year = year?;
        let part = |v: Option<i64>, default: i64| -> Option<u32> { u32::try_from(v.unwrap_or(default)).ok() };
        // Python raises an OverflowError instead of a ValueError for parts beyond the range of
        // a C int; see bugs/office-rtf.md.
        DateTime::new(year, part(month, 1)?, part(day, 1)?, part(hour, 0)?, part(minute, 0)?, part(second, 0)?)
    }
}

impl RtfHandler for RtfInfoParser {
    fn open_destination(&mut self, state: &mut ParserState, destination: usize) {
        let cword = state.arena[destination].cword.as_deref().unwrap_or_default();
        if cword == b"info" {
            self.collecting = true;
        } else if lookup(INFO_DATE_FIELDS, cword).is_some() {
            self.date_parts = [None; 6];
        }
    }

    fn close_destination(&mut self, state: &mut ParserState, destination: usize) {
        let destination = &state.arena[destination];
        let Some(cword) = destination.cword.as_deref() else { return };
        if cword == b"info" {
            self.collecting = false;
            return;
        }
        if !self.collecting {
            return;
        }
        if let Some(name) = lookup(INFO_TEXT_FIELDS, cword) {
            let text: String = destination.data.iter().map(|b| *b as char).collect();
            let text = py_strip(&text);
            if !text.is_empty() {
                let text = text.to_string();
                self.set(name, InfoValue::Text(text));
            }
        } else if let Some(name) = lookup(INFO_DATE_FIELDS, cword) {
            if let Some(date) = self.assemble_date() {
                self.set(name, InfoValue::Date(date));
            }
        }
    }

    fn control_word(&mut self, state: &mut ParserState, cword: &[u8], param: Option<&[u8]>) {
        let Some(param) = param else { return };
        if !self.collecting {
            return;
        }
        let Some(current) = state.current().cword.as_deref() else { return };
        if lookup(INFO_DATE_FIELDS, current).is_some() {
            if let Some(k) = INFO_DATE_PARTS.iter().position(|p| p.as_bytes() == cword) {
                self.date_parts[k] = Some(parse_param(param));
            }
        } else if current == b"info" {
            if let Some(name) = lookup(INFO_COUNT_FIELDS, cword) {
                self.set(name, InfoValue::Int(parse_param(param)));
            }
        }
    }
}
