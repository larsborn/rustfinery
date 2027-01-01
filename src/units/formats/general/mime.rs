//! A port of the parts of Python's `email` package that `httprequest` uses: `BytesParser` with
//! the `compat32` policy (the feed parser), and of `Message` the header lookup, `get_param`,
//! `walk` and `get_payload(decode=True)`.
//!
//! Python decodes the input as ASCII with `surrogateescape`; here a line is kept as bytes, and a
//! byte of 0x80 or more stands for the surrogate that Python would hold. A header value that is
//! fetched becomes text in which each such byte is U+FFFD, as `compat32` does it by wrapping the
//! value in a `Header` with the charset `unknown-8bit`.

use std::collections::VecDeque;

use crate::error::{Error, Result};

/// A matcher on the stack of the buffered input that ends the current message.
#[derive(Clone)]
enum EofMatcher {
    /// `NLCRE.match`: the line starts with a line break.
    Newline,
    /// `boundarymatch` for the given separator; `None` for one that never matches.
    Boundary(Option<Vec<u8>>),
}

#[derive(Clone, Debug)]
pub enum Payload {
    None,
    Text(Vec<u8>),
    Parts(Vec<usize>),
}

#[derive(Clone, Debug)]
pub struct Message {
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub payload: Payload,
    pub default_type: &'static str,
    /// Whether the input was text decoded as Latin-1 (`Parser.parsestr`) rather than bytes
    /// decoded with `surrogateescape` (`BytesParser.parsebytes`).
    pub latin1: bool,
}

/// A parameter value as `Message.get_param` returns it: a string or, for RFC 2231 encoded
/// parameters, the triple of charset, language and value.
#[derive(Clone, Debug, PartialEq)]
pub enum Param {
    Str(String),
    Tuple(Option<String>, Option<String>, String),
}

/// Python's `str.isspace` for the characters that can occur here.
fn is_py_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1f' | '\u{85}' | '\u{a0}')
        || (c > '\u{ff}' && c.is_whitespace())
}

pub fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_space)
}

fn py_lower(s: &str) -> String {
    s.to_lowercase()
}

/// `email.utils.unquote`.
fn unquote(s: &str) -> String {
    let n = s.chars().count();
    if n > 1 {
        if s.starts_with('"') && s.ends_with('"') {
            return s[1..s.len() - 1].replace("\\\\", "\\").replace("\\\"", "\"");
        }
        if s.starts_with('<') && s.ends_with('>') {
            return s[1..s.len() - 1].to_string();
        }
    }
    s.to_string()
}

/// `email.utils.quote`.
fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The value of a header as `compat32` hands it to the application.
fn fetch(raw: &[u8], latin1: bool) -> String {
    raw.iter().map(|&b| if b < 0x80 || latin1 { b as char } else { '\u{FFFD}' }).collect()
}

/// `email.message._splitparam(value)[0]`.
fn split_param_head(value: &str) -> String {
    let head = value.split(';').next().unwrap_or("");
    py_strip(head).to_string()
}

/// `email.message._parseparam`.
fn parse_param(value: &str) -> Vec<String> {
    let mut s: Vec<char> = Some(';').into_iter().chain(value.chars()).collect();
    let mut plist = Vec::new();
    let count = |s: &[char], pat: &[char], end: usize| -> usize {
        let mut n = 0;
        let mut k = 0;
        while k + pat.len() <= end {
            if &s[k..k + pat.len()] == pat {
                n += 1;
                k += pat.len();
            } else {
                k += 1;
            }
        }
        n
    };
    let find = |s: &[char], start: usize| -> Option<usize> { (start..s.len()).find(|&k| s[k] == ';') };
    while s.first() == Some(&';') {
        s.remove(0);
        let mut end = find(&s, 0).map(|e| e as isize).unwrap_or(-1);
        while end > 0 && (count(&s, &['"'], end as usize) - count(&s, &['\\', '"'], end as usize)) % 2 == 1 {
            end = find(&s, end as usize + 1).map(|e| e as isize).unwrap_or(-1);
        }
        let end = if end < 0 { s.len() } else { end as usize };
        let f: String = s[..end].iter().collect();
        let f = match f.find('=') {
            Some(i) => format!("{}={}", py_lower(py_strip(&f[..i])), py_strip(&f[i + 1..])),
            None => f,
        };
        plist.push(py_strip(&f).to_string());
        s.drain(..end);
    }
    plist
}

/// `urllib.parse.unquote(s, encoding="latin-1")`.
fn percent_unquote_latin1(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut k = 0;
    while k < chars.len() {
        if !chars[k].is_ascii() {
            out.push(chars[k]);
            k += 1;
            continue;
        }
        let start = k;
        while k < chars.len() && chars[k].is_ascii() {
            k += 1;
        }
        let run: Vec<u8> = chars[start..k].iter().map(|c| *c as u8).collect();
        for b in unquote_to_bytes(&run) {
            out.push(b as char);
        }
    }
    out
}

/// `urllib.parse.unquote_to_bytes`.
pub fn unquote_to_bytes(s: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16);
    let mut bits = s.split(|b| *b == b'%');
    let mut out = bits.next().unwrap_or(&[]).to_vec();
    for item in bits {
        match (item.first().and_then(|b| hex(*b)), item.get(1).and_then(|b| hex(*b))) {
            (Some(h), Some(l)) => {
                out.push((h << 4 | l) as u8);
                out.extend_from_slice(&item[2..]);
            }
            _ => {
                out.push(b'%');
                out.extend_from_slice(item);
            }
        }
    }
    out
}

/// A parameter value while `decode_params` works on it.
enum Raw {
    Str(String),
    Tuple(Option<String>, Option<String>, String),
}

/// `rfc2231_continuation.match(name)`: the name and the number, if any.
fn rfc2231_continuation(name: &str) -> Option<(String, Option<String>)> {
    let star = name.find('*')?;
    let base = &name[..star];
    if base.is_empty() || !base.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let rest = &name[star + 1..];
    if rest.is_empty() {
        return Some((base.to_string(), None));
    }
    let digits = rest.strip_suffix('*').unwrap_or(rest);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return Some((base.to_string(), Some(digits.to_string())));
    }
    None
}

/// `email.utils.decode_params`.
fn decode_params(params: Vec<(String, String)>) -> Result<Vec<(String, Raw)>> {
    let mut iter = params.into_iter();
    let (n0, v0) = iter.next().unwrap_or_default();
    let mut new_params = vec![(n0, Raw::Str(v0))];
    let mut rfc2231: Vec<(String, Vec<(Option<num_bigint::BigInt>, String, bool)>)> = Vec::new();
    for (name, value) in iter {
        let encoded = name.ends_with('*');
        let value = unquote(&value);
        match rfc2231_continuation(&name) {
            Some((base, num)) => {
                let num = num.map(|n| n.parse::<num_bigint::BigInt>().unwrap());
                match rfc2231.iter_mut().find(|(k, _)| *k == base) {
                    Some((_, list)) => list.push((num, value, encoded)),
                    None => rfc2231.push((base, vec![(num, value, encoded)])),
                }
            }
            None => new_params.push((name, Raw::Str(format!("\"{}\"", quote(&value))))),
        }
    }
    for (name, mut continuations) in rfc2231 {
        if continuations.len() > 1 {
            let some = continuations.iter().filter(|c| c.0.is_some()).count();
            if some != 0 && some != continuations.len() {
                return Err(Error::Type("'<' not supported between instances of 'int' and 'NoneType'".into()));
            }
        }
        continuations.sort_by(|a, b| {
            a.0.cmp(&b.0).then_with(|| a.1.chars().cmp(b.1.chars())).then_with(|| a.2.cmp(&b.2))
        });
        let mut parts = Vec::new();
        let mut extended = false;
        for (_, s, encoded) in continuations {
            if encoded {
                parts.push(percent_unquote_latin1(&s));
                extended = true;
            } else {
                parts.push(s);
            }
        }
        let value = quote(&parts.concat());
        if extended {
            let pieces: Vec<&str> = value.splitn(3, '\'').collect();
            if pieces.len() <= 2 {
                new_params.push((name, Raw::Tuple(None, None, format!("\"{}\"", value))));
            } else {
                new_params.push((
                    name,
                    Raw::Tuple(Some(pieces[0].to_string()), Some(pieces[1].to_string()), format!("\"{}\"", pieces[2])),
                ));
            }
        } else {
            new_params.push((name, Raw::Str(format!("\"{}\"", value))));
        }
    }
    Ok(new_params)
}

impl Message {
    fn new(default_type: &'static str, latin1: bool) -> Message {
        Message { headers: Vec::new(), payload: Payload::None, default_type, latin1 }
    }

    /// `Message.get`: the first value of the header, as text.
    pub fn get(&self, name: &str) -> Option<String> {
        let name = name.to_ascii_lowercase();
        self.headers.iter().find(|(k, _)| k.to_ascii_lowercase() == name.as_bytes()).map(|(_, v)| fetch(v, self.latin1))
    }

    pub fn get_content_type(&self) -> String {
        match self.get("content-type") {
            None => self.default_type.to_string(),
            Some(value) => {
                let ctype = py_lower(&split_param_head(&value));
                if ctype.matches('/').count() != 1 {
                    "text/plain".to_string()
                } else {
                    ctype
                }
            }
        }
    }

    pub fn get_content_maintype(&self) -> String {
        self.get_content_type().split('/').next().unwrap_or("").to_string()
    }

    /// `Message.get_param(param, None, header)`.
    pub fn get_param(&self, param: &str, header: &str) -> Result<Option<Param>> {
        let Some(value) = self.get(header) else { return Ok(None) };
        let mut params = Vec::new();
        for p in parse_param(&value) {
            match p.find('=') {
                Some(i) => params.push((py_strip(&p[..i]).to_string(), py_strip(&p[i + 1..]).to_string())),
                None => params.push((py_strip(&p).to_string(), String::new())),
            }
        }
        let wanted = py_lower(param);
        for (k, v) in decode_params(params)? {
            if py_lower(&k) == wanted {
                return Ok(Some(match v {
                    Raw::Str(s) => Param::Str(unquote(&s)),
                    Raw::Tuple(c, l, s) => Param::Tuple(c, l, unquote(&s)),
                }));
            }
        }
        Ok(None)
    }

    /// `Message.get_boundary`.
    fn get_boundary(&self) -> Result<Option<String>> {
        let Some(boundary) = self.get_param("boundary", "content-type")? else { return Ok(None) };
        let collapsed = match boundary {
            Param::Str(s) => unquote(&s),
            Param::Tuple(charset, _, text) => collapse_rfc2231(charset.as_deref().unwrap_or("us-ascii"), &text),
        };
        Ok(Some(collapsed.trim_end_matches(is_py_space).to_string()))
    }
}

/// `email.utils.collapse_rfc2231_value` for a triple, for the codecs that matter here.
fn collapse_rfc2231(charset: &str, text: &str) -> String {
    let mut raw = Vec::new();
    for c in text.chars() {
        if (c as u32) < 256 {
            raw.push(c as u32 as u8);
        } else {
            raw.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
        }
    }
    let normal = charset.to_ascii_lowercase().replace(['-', '_'], "");
    match normal.as_str() {
        "utf8" => String::from_utf8_lossy(&raw).into_owned(),
        "latin1" | "iso88591" | "l1" | "8859" | "cp819" | "latin" => raw.iter().map(|&b| b as char).collect(),
        "ascii" | "usascii" | "646" => raw.iter().map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' }).collect(),
        _ => unquote(text),
    }
}

/// `NLCRE.match`: the line starts with a line break.
fn starts_with_newline(line: &[u8]) -> bool {
    matches!(line.first(), Some(b'\r') | Some(b'\n'))
}

/// `headerRE.match`.
fn header_match(line: &[u8]) -> bool {
    if line.starts_with(b"From ") {
        return true;
    }
    if matches!(line.first(), Some(b'\t') | Some(b' ')) {
        return true;
    }
    for &b in line {
        if b == b':' {
            return true;
        }
        if !(0x21..=0x7e).contains(&b) {
            return false;
        }
    }
    false
}

/// `boundarymatch`: `None` if the line is no boundary, otherwise whether it closes.
fn boundary_match(separator: &[u8], line: &[u8]) -> Option<bool> {
    let rest = line.strip_prefix(separator)?;
    let (end, rest) = match rest.strip_prefix(b"--") {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let start = rest.iter().position(|b| *b != b' ' && *b != b'\t').unwrap_or(rest.len());
    match &rest[start..] {
        b"" | b"\r\n" | b"\r" | b"\n" => Some(end),
        _ => None,
    }
}

/// The trailing line break that `NLCRE_eol` finds.
fn strip_eol(text: &mut Vec<u8>) {
    if text.ends_with(b"\r\n") {
        text.truncate(text.len() - 2);
    } else if matches!(text.last(), Some(b'\r') | Some(b'\n')) {
        text.pop();
    }
}

/// The feed parser with all of its input at once.
struct Parser {
    lines: VecDeque<Vec<u8>>,
    eofstack: Vec<EofMatcher>,
    messages: Vec<Message>,
    stack: Vec<usize>,
    last: usize,
    latin1: bool,
}

/// Splits text into lines that keep their ends, at `\r\n`, `\r` and `\n`.
fn split_lines(data: &[u8]) -> VecDeque<Vec<u8>> {
    let mut out = VecDeque::new();
    let mut start = 0;
    let mut k = 0;
    while k < data.len() {
        match data[k] {
            b'\n' => {
                out.push_back(data[start..=k].to_vec());
                start = k + 1;
            }
            b'\r' => {
                if data.get(k + 1) == Some(&b'\n') {
                    k += 1;
                }
                out.push_back(data[start..=k].to_vec());
                start = k + 1;
            }
            _ => {}
        }
        k += 1;
    }
    if start < data.len() {
        out.push_back(data[start..].to_vec());
    }
    out
}

impl Parser {
    /// `BufferedSubFile.readline`; an empty line is the end of the input.
    fn readline(&mut self) -> Vec<u8> {
        let Some(line) = self.lines.pop_front() else { return Vec::new() };
        for matcher in self.eofstack.iter().rev() {
            let ends = match matcher {
                EofMatcher::Newline => starts_with_newline(&line),
                EofMatcher::Boundary(Some(separator)) => boundary_match(separator, &line).is_some(),
                EofMatcher::Boundary(None) => false,
            };
            if ends {
                self.lines.push_front(line);
                return Vec::new();
            }
        }
        line
    }

    fn unreadline(&mut self, line: Vec<u8>) {
        self.lines.push_front(line);
    }

    fn cur(&mut self) -> &mut Message {
        let k = *self.stack.last().unwrap();
        &mut self.messages[k]
    }

    fn new_message(&mut self) {
        let mut msg = Message::new("text/plain", self.latin1);
        if let Some(&cur) = self.stack.last() {
            if self.messages[cur].get_content_type() == "multipart/digest" {
                msg.default_type = "message/rfc822";
            }
        }
        let index = self.messages.len();
        self.messages.push(msg);
        if let Some(&parent) = self.stack.last() {
            match &mut self.messages[parent].payload {
                Payload::Parts(parts) => parts.push(index),
                payload => *payload = Payload::Parts(vec![index]),
            }
        }
        self.stack.push(index);
        self.last = index;
    }

    fn pop_message(&mut self) -> usize {
        self.stack.pop().unwrap()
    }

    fn rest(&mut self) -> Vec<Vec<u8>> {
        let mut lines = Vec::new();
        loop {
            let line = self.readline();
            if line.is_empty() {
                return lines;
            }
            lines.push(line);
        }
    }

    fn parsegen(&mut self) -> Result<()> {
        self.new_message();
        let mut headers = Vec::new();
        loop {
            let line = self.readline();
            if line.is_empty() {
                break;
            }
            if !header_match(&line) {
                if !starts_with_newline(&line) {
                    self.unreadline(line);
                }
                break;
            }
            headers.push(line);
        }
        self.parse_headers(headers);
        let ctype = self.cur().get_content_type();
        if ctype == "message/delivery-status" {
            loop {
                self.eofstack.push(EofMatcher::Newline);
                self.parsegen()?;
                self.pop_message();
                self.eofstack.pop();
                let _ = self.readline();
                let line = self.readline();
                if line.is_empty() {
                    break;
                }
                self.unreadline(line);
            }
            return Ok(());
        }
        let maintype = ctype.split('/').next().unwrap_or("").to_string();
        if maintype == "message" {
            self.parsegen()?;
            self.pop_message();
            return Ok(());
        }
        if maintype == "multipart" {
            let Some(boundary) = self.cur().get_boundary()? else {
                let lines = self.rest().concat();
                self.cur().payload = Payload::Text(lines);
                return Ok(());
            };
            // A boundary with characters other than ASCII never matches a line, whose bytes
            // beyond ASCII are surrogates in Python.
            let latin1 = self.latin1;
            let separator: Option<Vec<u8>> = boundary
                .chars()
                .all(|c| c.is_ascii() || (latin1 && (c as u32) < 256))
                .then(|| b"--".iter().copied().chain(boundary.chars().map(|c| c as u32 as u8)).collect());
            let matches = |line: &[u8]| separator.as_ref().and_then(|s| boundary_match(s, line));
            let mut capturing_preamble = true;
            let mut preamble: Vec<Vec<u8>> = Vec::new();
            let mut close_boundary_seen = false;
            loop {
                let line = self.readline();
                if line.is_empty() {
                    break;
                }
                match matches(&line) {
                    Some(true) => {
                        close_boundary_seen = true;
                        break;
                    }
                    Some(false) => {
                        if capturing_preamble {
                            capturing_preamble = false;
                            self.unreadline(line);
                            continue;
                        }
                        loop {
                            let line = self.readline();
                            if matches(&line).is_none() {
                                self.unreadline(line);
                                break;
                            }
                        }
                        self.eofstack.push(EofMatcher::Boundary(separator.clone()));
                        self.parsegen()?;
                        let last = self.last;
                        if self.messages[last].get_content_maintype() != "multipart" {
                            if let Payload::Text(text) = &mut self.messages[last].payload {
                                strip_eol(text);
                            }
                        }
                        self.eofstack.pop();
                        self.pop_message();
                        self.last = *self.stack.last().unwrap();
                    }
                    None => preamble.push(line),
                }
            }
            if capturing_preamble {
                self.cur().payload = Payload::Text(preamble.concat());
                self.rest();
                return Ok(());
            }
            if !close_boundary_seen {
                return Ok(());
            }
            self.rest();
            return Ok(());
        }
        let lines = self.rest().concat();
        self.cur().payload = Payload::Text(lines);
        Ok(())
    }

    fn parse_headers(&mut self, lines: Vec<Vec<u8>>) {
        let mut lastheader = false;
        let mut lastvalue: Vec<Vec<u8>> = Vec::new();
        let count = lines.len();
        for (lineno, line) in lines.into_iter().enumerate() {
            if line[0] == b' ' || line[0] == b'\t' {
                if !lastheader {
                    continue;
                }
                lastvalue.push(line);
                continue;
            }
            if lastheader {
                let header = source_parse(&lastvalue);
                self.cur().headers.push(header);
                lastheader = false;
                lastvalue.clear();
            }
            if line.starts_with(b"From ") {
                if lineno == 0 {
                    continue;
                } else if lineno == count - 1 {
                    self.unreadline(line);
                    return;
                } else {
                    continue;
                }
            }
            match line.iter().position(|b| *b == b':') {
                Some(0) | None => continue,
                Some(_) => {
                    lastheader = true;
                    lastvalue = vec![line];
                }
            }
        }
        if lastheader {
            let header = source_parse(&lastvalue);
            self.cur().headers.push(header);
        }
    }
}

/// `compat32.header_source_parse`.
fn source_parse(lines: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let first = &lines[0];
    let colon = first.iter().position(|b| *b == b':').unwrap();
    let name = first[..colon].to_vec();
    let mut value = first[colon + 1..].to_vec();
    for line in &lines[1..] {
        value.extend_from_slice(line);
    }
    let start = value.iter().position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n')).unwrap_or(value.len());
    let mut value = value[start..].to_vec();
    while matches!(value.last(), Some(b'\r') | Some(b'\n')) {
        value.pop();
    }
    (name, value)
}

/// The result of `BytesParser().parsebytes(data)`: all messages, the root first.
pub struct Parsed {
    pub messages: Vec<Message>,
}

/// `BytesParser().parsebytes(data)`.
pub fn parse_bytes(data: &[u8]) -> Result<Parsed> {
    parse(data, false)
}

/// `Parser().parsestr(data.decode('iso-8859-1'))`.
pub fn parse_latin1(data: &[u8]) -> Result<Parsed> {
    parse(data, true)
}

fn parse(data: &[u8], latin1: bool) -> Result<Parsed> {
    let mut parser = Parser {
        lines: split_lines(data),
        eofstack: Vec::new(),
        messages: Vec::new(),
        stack: Vec::new(),
        last: 0,
        latin1,
    };
    parser.parsegen()?;
    Ok(Parsed { messages: parser.messages })
}

impl Parsed {
    /// `Message.walk` from the root: the indices of all messages, depth first.
    pub fn walk(&self) -> Vec<usize> {
        let mut out = Vec::new();
        fn visit(p: &Parsed, k: usize, out: &mut Vec<usize>) {
            out.push(k);
            if let Payload::Parts(parts) = &p.messages[k].payload {
                for &part in parts {
                    visit(p, part, out);
                }
            }
        }
        if !self.messages.is_empty() {
            visit(self, 0, &mut out);
        }
        out
    }
}

impl Message {
    /// `Message.get_payload(decode=True)`; `None` for a multipart message.
    pub fn get_payload_decoded(&self) -> Option<Vec<u8>> {
        let bpayload = match &self.payload {
            Payload::Parts(_) => return None,
            Payload::None => Vec::new(),
            Payload::Text(text) => text.clone(),
        };
        let cte = self.get("content-transfer-encoding").unwrap_or_default();
        let cte = py_lower(py_strip(&cte));
        match cte.as_str() {
            "quoted-printable" => Some(a2b_qp(&bpayload)),
            "base64" => {
                let joined: Vec<u8> = bytes_splitlines(&bpayload).concat();
                Some(decode_b(&joined))
            }
            "x-uuencode" | "uuencode" | "uue" | "x-uue" => Some(decode_uu(&bpayload).unwrap_or(bpayload)),
            _ => Some(bpayload),
        }
    }
}

/// `bytes.splitlines()` without the line ends.
fn bytes_splitlines(data: &[u8]) -> Vec<Vec<u8>> {
    split_lines(data)
        .into_iter()
        .map(|mut line| {
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
            } else if matches!(line.last(), Some(b'\r') | Some(b'\n')) {
                line.pop();
            }
            line
        })
        .collect()
}

/// `binascii.a2b_qp` without the header mode.
fn a2b_qp(data: &[u8]) -> Vec<u8> {
    let hex = |k: usize| data.get(k).and_then(|b| (*b as char).to_digit(16)).map(|v| v as u8);
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        if data[k] != b'=' {
            out.push(data[k]);
            k += 1;
            continue;
        }
        k += 1;
        if k >= data.len() {
            break;
        }
        if data[k] == b'\n' || data[k] == b'\r' {
            if data[k] != b'\n' {
                while k < data.len() && data[k] != b'\n' {
                    k += 1;
                }
            }
            if k < data.len() {
                k += 1;
            }
        } else if data[k] == b'=' {
            out.push(b'=');
            k += 1;
        } else if let (Some(hi), Some(lo)) = (hex(k), hex(k + 1)) {
            out.push(hi << 4 | lo);
            k += 2;
        } else {
            out.push(b'=');
        }
    }
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `binascii.a2b_base64(data, strict_mode=strict)`; `None` where it raises.
fn a2b_base64(data: &[u8], strict: bool) -> Option<Vec<u8>> {
    let mut lookup = [0xFFu8; 256];
    for (k, c) in B64.iter().enumerate() {
        lookup[*c as usize] = k as u8;
    }
    if strict && data.first() == Some(&b'=') {
        return None;
    }
    let mut out = Vec::new();
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0u8;
    let mut padding_started = false;
    for (k, &c) in data.iter().enumerate() {
        let remaining = data.len() - k;
        if c == b'=' {
            padding_started = true;
            if strict && quad == 0 {
                return None;
            }
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    if strict && remaining > 1 {
                        return None;
                    }
                    return Some(out);
                }
            }
            continue;
        }
        let v = lookup[c as usize];
        if v >= 64 {
            if strict {
                return None;
            }
            continue;
        }
        if strict && padding_started {
            return None;
        }
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push(left << 2 | v >> 4);
                left = v & 0x0F;
            }
            2 => {
                quad = 3;
                out.push(left << 4 | v >> 2);
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push(left << 6 | v);
                left = 0;
            }
        }
    }
    if quad == 0 {
        Some(out)
    } else {
        None
    }
}

/// `email._encoded_words.decode_b`, the value only.
fn decode_b(encoded: &[u8]) -> Vec<u8> {
    let pad_err = encoded.len() % 4;
    let mut padded = encoded.to_vec();
    if pad_err != 0 {
        padded.extend_from_slice(&b"==="[..4 - pad_err]);
    }
    if let Some(v) = a2b_base64(&padded, true) {
        return v;
    }
    if let Some(v) = a2b_base64(encoded, false) {
        return v;
    }
    let mut padded = encoded.to_vec();
    padded.extend_from_slice(b"==");
    if let Some(v) = a2b_base64(&padded, false) {
        return v;
    }
    encoded.to_vec()
}

/// `binascii.a2b_uu`; `None` where it raises.
fn a2b_uu(line: &[u8]) -> Option<Vec<u8>> {
    let first = line.first().copied().unwrap_or(0);
    let mut bin_len = (first.wrapping_sub(b' ') & 0o77) as usize;
    let mut out = Vec::with_capacity(bin_len);
    let mut k = 1;
    let mut leftchar: u32 = 0;
    let mut leftbits = 0;
    while bin_len > 0 {
        let available = k < line.len();
        let mut ch = if available { line[k] } else { 0 };
        if ch == b'\n' || ch == b'\r' || !available {
            ch = 0;
        } else {
            if ch < b' ' || ch > b' ' + 64 {
                return None;
            }
            ch = (ch - b' ') & 0o77;
        }
        leftchar = (leftchar << 6) | ch as u32;
        leftbits += 6;
        if leftbits >= 8 {
            leftbits -= 8;
            out.push((leftchar >> leftbits) as u8);
            leftchar &= (1 << leftbits) - 1;
            bin_len -= 1;
        }
        k += 1;
    }
    while k < line.len() {
        let ch = line[k];
        if ch != b' ' && ch != b' ' + 64 && ch != b'\n' && ch != b'\r' {
            return None;
        }
        k += 1;
    }
    Some(out)
}

/// Python's `int(text, 8)` on bytes: whether it succeeds.
fn is_py_octal(text: &[u8]) -> bool {
    let t = text.trim_ascii();
    let t = t.strip_prefix(b"+").or_else(|| t.strip_prefix(b"-")).unwrap_or(t);
    let t = if t.len() >= 2 && t[0] == b'0' && (t[1] == b'o' || t[1] == b'O') {
        let r = &t[2..];
        r.strip_prefix(b"_").unwrap_or(r)
    } else {
        t
    };
    if t.is_empty() || t[0] == b'_' || t[t.len() - 1] == b'_' {
        return false;
    }
    let mut prev_underscore = false;
    for &b in t {
        if b == b'_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else if (b'0'..=b'7').contains(&b) {
            prev_underscore = false;
        } else {
            return false;
        }
    }
    true
}

/// `email.message._decode_uu`; `None` where it raises `ValueError`.
fn decode_uu(encoded: &[u8]) -> Option<Vec<u8>> {
    let lines = bytes_splitlines(encoded);
    let mut iter = lines.iter();
    loop {
        let line = iter.next()?;
        if let Some(rest) = line.strip_prefix(b"begin ") {
            let mode = rest.split(|b| *b == b' ').next().unwrap_or(b"");
            if is_py_octal(mode) {
                break;
            }
        }
    }
    let mut out = Vec::new();
    for line in iter {
        if line.is_empty() {
            return None;
        }
        let stripped = {
            let s = line.iter().position(|b| !b" \t\r\n\x0c".contains(b)).unwrap_or(line.len());
            let e = line.iter().rposition(|b| !b" \t\r\n\x0c".contains(b)).map(|e| e + 1).unwrap_or(s);
            &line[s..e.max(s)]
        };
        if stripped == b"end" {
            break;
        }
        match a2b_uu(line) {
            Some(d) => out.extend(d),
            None => {
                let nbytes = ((line[0].wrapping_sub(32) & 63) as usize * 4 + 5) / 3;
                out.extend(a2b_uu(&line[..nbytes.min(line.len())])?);
            }
        }
    }
    Some(out)
}
