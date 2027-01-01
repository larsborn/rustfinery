//! The parts of Python's `email` package that `xtmail` relies on: `email.feedparser` (the
//! message tree), `email.message.Message` (headers, parameters, file names, payloads), the
//! `compat32` policy, and the helpers of `email.utils`, `quopri`, `base64` and `binascii` that
//! these call.
//!
//! Python parses a message from bytes by decoding them as ASCII with the error handler
//! `surrogateescape`. Here, text is a `String` in which every byte above 0x7F stands for itself
//! as the private use character U+F700 + byte (see [`from_raw`]), which behaves like the
//! surrogate of Python: it is no white space, has no case and survives the round trip.

use std::collections::VecDeque;

use crate::error::{Error, Result};

const RAW_BASE: u32 = 0xF700;

/// The text that Python gets from `bytes.decode('ascii', 'surrogateescape')`.
pub fn from_raw(data: &[u8]) -> String {
    data.iter().map(|&b| if b < 0x80 { b as char } else { char::from_u32(RAW_BASE + b as u32).unwrap() }).collect()
}

/// `str.encode('ascii', 'surrogateescape')` for text that came from [`from_raw`].
pub fn to_raw(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| {
            let n = c as u32;
            if (RAW_BASE + 0x80..=RAW_BASE + 0xFF).contains(&n) {
                (n - RAW_BASE) as u8
            } else {
                n as u8
            }
        })
        .collect()
}

/// Python's `str.isspace`.
pub fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `str.strip()`
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

/// `str.lower()`
pub fn py_lower(s: &str) -> String {
    s.to_lowercase()
}

/// The lines of the text with their line breaks, as a `StringIO` with `newline=''` reads them.
fn split_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut k = 0;
    while k < bytes.len() {
        match bytes[k] {
            b'\n' => {
                lines.push(text[start..=k].to_string());
                start = k + 1;
            }
            b'\r' => {
                if bytes.get(k + 1) == Some(&b'\n') {
                    k += 1;
                }
                lines.push(text[start..=k].to_string());
                start = k + 1;
            }
            _ => {}
        }
        k += 1;
    }
    if start < bytes.len() {
        lines.push(text[start..].to_string());
    }
    lines
}

/// `NLCRE_eol`: removes one line break at the end.
fn strip_eol(s: &str) -> &str {
    if let Some(t) = s.strip_suffix("\r\n") {
        t
    } else if let Some(t) = s.strip_suffix('\n') {
        t
    } else if let Some(t) = s.strip_suffix('\r') {
        t
    } else {
        s
    }
}

/// `NLCRE.match`: whether the line starts with a line break.
fn starts_with_newline(s: &str) -> bool {
    s.starts_with('\r') || s.starts_with('\n')
}

/// `headerRE = ^(From |[\041-\071\073-\176]*:|[\t ])`
fn is_header_line(line: &str) -> bool {
    if line.starts_with("From ") || line.starts_with('\t') || line.starts_with(' ') {
        return true;
    }
    for c in line.chars() {
        match c {
            ':' => return true,
            '\x21'..='\x39' | '\x3b'..='\x7e' => continue,
            _ => return false,
        }
    }
    false
}

/// The match of `boundaryendRE` after the separator: whether it is the closing boundary and
/// whether a line break follows.
struct BoundaryMatch {
    end: bool,
    linesep: bool,
}

fn boundary_match(line: &str, separator: &str) -> Option<BoundaryMatch> {
    let rest = line.strip_prefix(separator)?;
    let (end, rest) = match rest.strip_prefix("--") {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let (linesep, rest) = if let Some(r) = rest.strip_prefix("\r\n") {
        (true, r)
    } else if let Some(r) = rest.strip_prefix('\r').or_else(|| rest.strip_prefix('\n')) {
        (true, r)
    } else {
        (false, rest)
    };
    // `$` matches at the end and before a line break at the end.
    if rest.is_empty() || rest == "\n" {
        Some(BoundaryMatch { end, linesep })
    } else {
        None
    }
}

#[derive(Clone)]
enum Matcher {
    Blank,
    Boundary(String),
}

impl Matcher {
    fn matches(&self, line: &str) -> bool {
        match self {
            Matcher::Blank => starts_with_newline(line),
            Matcher::Boundary(separator) => boundary_match(line, separator).is_some(),
        }
    }
}

/// `BufferedSubFile` after all input was pushed. The empty string is the end of the input, as
/// in Python, also when a reader pushes it back.
struct Input {
    lines: VecDeque<String>,
    eofstack: Vec<Matcher>,
}

impl Input {
    fn readline(&mut self) -> String {
        let Some(line) = self.lines.pop_front() else {
            return String::new();
        };
        for matcher in self.eofstack.iter().rev() {
            if matcher.matches(&line) {
                self.lines.push_front(line);
                return String::new();
            }
        }
        line
    }

    fn unreadline(&mut self, line: String) {
        self.lines.push_front(line);
    }
}

/// The payload of a message.
#[derive(Clone, Debug)]
pub enum Payload {
    None,
    Text(String),
    Parts(Vec<usize>),
}

/// The policy that header values are read with: `RawHeaders` returns them as stored,
/// `DecodedHeaders` decodes the bytes that they stand for with a codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Raw,
    /// Decoding with UTF-8 and the error handler `replace`; ASCII text is the same.
    DecodedUtf8,
}

/// A message: `email.message.Message` with the `compat32` policy.
#[derive(Clone, Debug)]
pub struct Message {
    pub headers: Vec<(String, String)>,
    pub payload: Payload,
    pub default_type: String,
    pub preamble: Option<String>,
    pub epilogue: Option<String>,
}

impl Message {
    fn new() -> Message {
        Message {
            headers: Vec::new(),
            payload: Payload::None,
            default_type: "text/plain".into(),
            preamble: None,
            epilogue: None,
        }
    }
}

/// A parsed message tree; the root is the message with index 0.
pub struct Tree {
    pub messages: Vec<Message>,
    pub policy: Policy,
}

/// `Message.get(name)`: the value of the first header of this name.
fn raw_get<'a>(msg: &'a Message, name: &str) -> Option<&'a str> {
    let name = py_lower(name);
    msg.headers.iter().find(|(k, _)| py_lower(k) == name).map(|(_, v)| v.as_str())
}

/// `_splitparam(value)[0]`
fn splitparam_first(value: &str) -> &str {
    py_strip(value.split(';').next().unwrap_or(""))
}

/// A parameter value: plain or RFC 2231 encoded as (charset, language, value).
#[derive(Clone, Debug, PartialEq)]
pub enum Param {
    Plain(String),
    Encoded(Option<String>, Option<String>, String),
}

/// `email.message._parseparam`
fn parseparam(value: &str) -> Vec<String> {
    let mut s: Vec<char> = std::iter::once(';').chain(value.chars()).collect();
    let mut plist = Vec::new();
    while s.first() == Some(&';') {
        s.remove(0);
        let find = |from: usize, s: &[char]| s[from.min(s.len())..].iter().position(|c| *c == ';').map(|p| p + from);
        let count = |s: &[char], end: usize| -> i64 {
            let quotes = s[..end].iter().filter(|c| **c == '"').count() as i64;
            let escaped = s[..end].windows(2).filter(|w| w[0] == '\\' && w[1] == '"').count() as i64;
            quotes - escaped
        };
        let mut end = find(0, &s);
        while let Some(e) = end {
            if e > 0 && count(&s, e).rem_euclid(2) == 1 {
                end = find(e + 1, &s);
            } else {
                break;
            }
        }
        let end = end.unwrap_or(s.len());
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

/// `email.utils.unquote`
pub fn unquote(s: &str) -> String {
    if s.chars().count() > 1 {
        if s.starts_with('"') && s.ends_with('"') {
            return s[1..s.len() - 1].replace("\\\\", "\\").replace("\\\"", "\"");
        }
        if s.starts_with('<') && s.ends_with('>') {
            return s[1..s.len() - 1].to_string();
        }
    }
    s.to_string()
}

/// `email._parseaddr.quote`
fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `urllib.parse.unquote(s, encoding='latin-1')`
fn percent_unquote_latin1(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut k = 0;
    while k < chars.len() {
        if chars[k] == '%' && k + 2 < chars.len() && chars[k + 1].is_ascii_hexdigit() && chars[k + 2].is_ascii_hexdigit() {
            let v = chars[k + 1].to_digit(16).unwrap() * 16 + chars[k + 2].to_digit(16).unwrap();
            out.push(char::from_u32(v).unwrap());
            k += 3;
        } else {
            out.push(chars[k]);
            k += 1;
        }
    }
    out
}

/// `rfc2231_continuation = ^(?P<name>\w+)\*((?P<num>[0-9]+)\*?)?$` with `re.ASCII`.
fn rfc2231_continuation(name: &str) -> Option<(&str, Option<&str>)> {
    let word = name.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
    if word == 0 || name.as_bytes().get(word) != Some(&b'*') {
        return None;
    }
    let base = &name[..word];
    let rest = &name[word + 1..];
    let rest_nl = rest.strip_suffix('\n').unwrap_or(rest);
    for r in [rest, rest_nl] {
        if r.is_empty() {
            return Some((base, None));
        }
        let digits = r.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            let tail = &r[digits..];
            if tail.is_empty() || tail == "*" {
                return Some((base, Some(&r[..digits])));
            }
        }
    }
    None
}

/// `email.utils.decode_params`
fn decode_params(params: Vec<(String, String)>) -> Result<Vec<(String, Param)>> {
    let mut it = params.into_iter();
    let mut new_params: Vec<(String, Param)> = Vec::new();
    if let Some((k, v)) = it.next() {
        new_params.push((k, Param::Plain(v)));
    }
    // name -> continuations (number, value, encoded), in the order of first occurrence
    type Continuation = (Option<num_bigint::BigUint>, String, bool);
    let mut rfc2231: Vec<(String, Vec<Continuation>)> = Vec::new();
    for (name, value) in it {
        let encoded = name.ends_with('*');
        let value = unquote(&value);
        if let Some((base, num)) = rfc2231_continuation(&name) {
            let num = num.map(|n| n.parse::<num_bigint::BigUint>().unwrap());
            match rfc2231.iter_mut().find(|(k, _)| k == base) {
                Some((_, list)) => list.push((num, value, encoded)),
                None => rfc2231.push((base.to_string(), vec![(num, value, encoded)])),
            }
        } else {
            new_params.push((name, Param::Plain(format!("\"{}\"", quote(&value)))));
        }
    }
    for (name, mut continuations) in rfc2231 {
        let has_none = continuations.iter().any(|c| c.0.is_none());
        let has_some = continuations.iter().any(|c| c.0.is_some());
        if has_none && has_some {
            return Err(Error::Type("'<' not supported between instances of 'int' and 'NoneType'".into()));
        }
        continuations.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
        let mut value = String::new();
        let mut extended = false;
        for (_, s, encoded) in continuations {
            if encoded {
                value.push_str(&percent_unquote_latin1(&s));
                extended = true;
            } else {
                value.push_str(&s);
            }
        }
        let value = quote(&value);
        if extended {
            let parts: Vec<&str> = value.splitn(3, '\'').collect();
            if parts.len() <= 2 {
                new_params.push((name, Param::Encoded(None, None, format!("\"{}\"", value))));
            } else {
                new_params.push((
                    name,
                    Param::Encoded(Some(parts[0].to_string()), Some(parts[1].to_string()), format!("\"{}\"", parts[2])),
                ));
            }
        } else {
            new_params.push((name, Param::Plain(format!("\"{}\"", value))));
        }
    }
    Ok(new_params)
}

/// `str.split('=', 1)` with the parts stripped, or the bare attribute with an empty value.
fn split_param(p: &str) -> (String, String) {
    match p.find('=') {
        Some(i) => (py_strip(&p[..i]).to_string(), py_strip(&p[i + 1..]).to_string()),
        None => (py_strip(p).to_string(), String::new()),
    }
}

impl Tree {
    /// `Message.get(name)` with the current policy.
    pub fn get(&self, msg: usize, name: &str) -> Option<String> {
        let value = raw_get(&self.messages[msg], name)?;
        Some(self.fetch(value))
    }

    /// `header_fetch_parse` of the current policy.
    pub fn fetch(&self, value: &str) -> String {
        match self.policy {
            Policy::Raw => value.to_string(),
            Policy::DecodedUtf8 => String::from_utf8_lossy(&to_raw(value)).into_owned(),
        }
    }

    /// `Message.items()`
    pub fn items(&self, msg: usize) -> Vec<(String, String)> {
        self.messages[msg].headers.iter().map(|(k, v)| (k.clone(), self.fetch(v))).collect()
    }

    pub fn get_content_type(&self, msg: usize) -> String {
        let Some(value) = self.get(msg, "content-type") else {
            return self.messages[msg].default_type.clone();
        };
        let ctype = py_lower(splitparam_first(&value));
        if ctype.matches('/').count() != 1 {
            return "text/plain".into();
        }
        ctype
    }

    pub fn get_content_maintype(&self, msg: usize) -> String {
        self.get_content_type(msg).split('/').next().unwrap_or("").to_string()
    }

    fn get_params_preserve(&self, msg: usize, header: &str) -> Result<Option<Vec<(String, Param)>>> {
        let Some(value) = self.get(msg, header) else { return Ok(None) };
        let params: Vec<(String, String)> = parseparam(&value).iter().map(|p| split_param(p)).collect();
        decode_params(params).map(Some)
    }

    /// `Message.get_param(param, header=header)`: `None` for the missing parameter.
    pub fn get_param(&self, msg: usize, param: &str, header: &str) -> Result<Option<Param>> {
        let Some(params) = self.get_params_preserve(msg, header)? else { return Ok(None) };
        let param = py_lower(param);
        for (k, v) in params {
            if py_lower(&k) == param {
                return Ok(Some(match v {
                    Param::Plain(v) => Param::Plain(unquote(&v)),
                    Param::Encoded(c, l, v) => Param::Encoded(c, l, unquote(&v)),
                }));
            }
        }
        Ok(None)
    }

    /// `Message.get_boundary()`
    pub fn get_boundary(&self, msg: usize) -> Result<Option<String>> {
        match self.get_param(msg, "boundary", "content-type")? {
            None => Ok(None),
            Some(p) => Ok(Some(collapse_rfc2231_value(&p)?.trim_end_matches(py_isspace).to_string())),
        }
    }

    /// `Message.get_filename()`
    pub fn get_filename(&self, msg: usize) -> Result<Option<String>> {
        let mut p = self.get_param(msg, "filename", "content-disposition")?;
        if p.is_none() {
            p = self.get_param(msg, "name", "content-type")?;
        }
        match p {
            None => Ok(None),
            Some(p) => Ok(Some(py_strip(&collapse_rfc2231_value(&p)?).to_string())),
        }
    }

    pub fn is_multipart(&self, msg: usize) -> bool {
        matches!(self.messages[msg].payload, Payload::Parts(_))
    }

    /// `Message.walk()`
    pub fn walk(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![0usize];
        while let Some(m) = stack.pop() {
            out.push(m);
            if let Payload::Parts(parts) = &self.messages[m].payload {
                stack.extend(parts.iter().rev());
            }
        }
        out
    }

    /// `Message.get_payload(decode=True)` for a message that is not a container: the bytes.
    pub fn get_payload_decoded(&self, msg: usize) -> Option<Vec<u8>> {
        let payload = match &self.messages[msg].payload {
            Payload::Parts(_) => return None,
            Payload::None => return None,
            Payload::Text(t) => t,
        };
        let cte = py_lower(py_strip(&self.get(msg, "content-transfer-encoding").unwrap_or_default()));
        let bpayload = to_raw(payload);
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

/// `email.utils.collapse_rfc2231_value`
pub fn collapse_rfc2231_value(value: &Param) -> Result<String> {
    match value {
        Param::Plain(v) => Ok(unquote(v)),
        Param::Encoded(charset, _, text) => {
            let charset = charset.as_deref().unwrap_or("us-ascii");
            // bytes(text, 'raw-unicode-escape')
            let mut raw = Vec::new();
            for c in text.chars() {
                match c as u32 {
                    n @ 0..=0xFF => raw.push(n as u8),
                    n @ 0x100..=0xFFFF => raw.extend_from_slice(format!("\\u{:04x}", n).as_bytes()),
                    n => raw.extend_from_slice(format!("\\U{:08x}", n).as_bytes()),
                }
            }
            match super::decode_replace(charset, &raw)? {
                Some(text) => Ok(text),
                None => Ok(unquote(text)),
            }
        }
    }
}

/// `bytes.splitlines()`
fn bytes_splitlines(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k < data.len() {
        match data[k] {
            b'\n' => {
                out.push(&data[start..k]);
                start = k + 1;
            }
            b'\r' => {
                out.push(&data[start..k]);
                if data.get(k + 1) == Some(&b'\n') {
                    k += 1;
                }
                start = k + 1;
            }
            _ => {}
        }
        k += 1;
    }
    if start < data.len() {
        out.push(&data[start..]);
    }
    out
}

/// `binascii.a2b_qp(data)`, which `quopri.decodestring` calls.
pub fn a2b_qp(data: &[u8]) -> Vec<u8> {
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

fn b64_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `binascii.a2b_base64(data, strict_mode=strict)`; `None` for a `binascii.Error`.
pub fn a2b_base64(data: &[u8], strict: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    if strict && data.first() == Some(&b'=') {
        return None;
    }
    let mut quad_pos = 0u32;
    let mut leftchar = 0u32;
    let mut pads = 0u32;
    let mut padding_started = false;
    for (i, &c) in data.iter().enumerate() {
        if c == b'=' {
            padding_started = true;
            if strict && quad_pos == 0 {
                return None;
            }
            if quad_pos >= 2 {
                pads += 1;
                if quad_pos + pads >= 4 {
                    if strict && i + 1 < data.len() {
                        return None;
                    }
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = b64_value(c) else {
            if strict {
                return None;
            }
            continue;
        };
        if strict && padding_started {
            return None;
        }
        pads = 0;
        match quad_pos {
            0 => {
                quad_pos = 1;
                leftchar = v;
            }
            1 => {
                quad_pos = 2;
                out.push(((leftchar << 2) | (v >> 4)) as u8);
                leftchar = v & 0x0F;
            }
            2 => {
                quad_pos = 3;
                out.push(((leftchar << 4) | (v >> 2)) as u8);
                leftchar = v & 0x03;
            }
            _ => {
                quad_pos = 0;
                out.push(((leftchar << 6) | v) as u8);
                leftchar = 0;
            }
        }
    }
    if quad_pos != 0 {
        return None;
    }
    Some(out)
}

/// `email._encoded_words.decode_b`: the decoded bytes or, if nothing works, the input.
pub fn decode_b(encoded: &[u8]) -> Vec<u8> {
    let pad_err = encoded.len() % 4;
    let mut padded = encoded.to_vec();
    if pad_err != 0 {
        padded.extend(std::iter::repeat_n(b'=', 4 - pad_err));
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

/// `binascii.a2b_uu(line)`; `None` for a `binascii.Error`.
fn a2b_uu(line: &[u8]) -> Option<Vec<u8>> {
    let Some((&first, mut rest)) = line.split_first() else {
        // A2B of nothing: 32 zero bytes? Python returns the bytes of length (0 - 32) & 63 = 32.
        return Some(vec![0; 32]);
    };
    let mut bin_len = (first.wrapping_sub(b' ') & 0o77) as usize;
    let mut out = Vec::with_capacity(bin_len);
    let mut leftchar: u32 = 0;
    let mut leftbits = 0u32;
    while bin_len > 0 {
        let this = match rest.first() {
            None | Some(b'\n') | Some(b'\r') => 0u32,
            Some(&c) => {
                if !(b' '..=b' ' + 64).contains(&c) {
                    return None;
                }
                ((c - b' ') & 0o77) as u32
            }
        };
        if !rest.is_empty() {
            rest = &rest[1..];
        }
        leftchar = (leftchar << 6) | this;
        leftbits += 6;
        if leftbits >= 8 {
            leftbits -= 8;
            out.push((leftchar >> leftbits) as u8);
            leftchar &= (1 << leftbits) - 1;
            bin_len -= 1;
        }
    }
    for &c in rest {
        if c != b' ' && c != b' ' + 64 && c != b'\n' && c != b'\r' {
            return None;
        }
    }
    Some(out)
}

/// `int(mode, base=8)` for a byte string: whether it is a valid octal literal.
fn is_octal_literal(mode: &[u8]) -> bool {
    let s = trim_bytes(mode, b" \t\n\r\x0b\x0c");
    let s = s.strip_prefix(b"+").or_else(|| s.strip_prefix(b"-")).unwrap_or(s);
    let mut s = s;
    let mut prefixed = false;
    if s.len() >= 2 && s[0] == b'0' && (s[1] | 0x20) == b'o' {
        s = &s[2..];
        prefixed = true;
    }
    if s.is_empty() {
        return false;
    }
    let mut underscore = !prefixed;
    for &c in s {
        if c == b'_' {
            if underscore {
                return false;
            }
            underscore = true;
        } else if (b'0'..=b'7').contains(&c) {
            underscore = false;
        } else {
            return false;
        }
    }
    !underscore
}

/// `email.message._decode_uu`; `None` where it raises a `ValueError`.
fn decode_uu(encoded: &[u8]) -> Option<Vec<u8>> {
    let lines = bytes_splitlines(encoded);
    let mut it = lines.into_iter();
    loop {
        let line = it.next()?;
        if let Some(rest) = line.strip_prefix(b"begin ") {
            let mode = rest.split(|b| *b == b' ').next().unwrap_or(b"");
            if is_octal_literal(mode) {
                break;
            }
        }
    }
    let mut out = Vec::new();
    for line in it {
        if line.is_empty() {
            return None;
        }
        let trimmed = trim_bytes(line, b" \t\r\n\x0c");
        if trimmed == b"end" {
            break;
        }
        let decoded = match a2b_uu(line) {
            Some(d) => d,
            None => {
                let nbytes = (((line[0].wrapping_sub(32)) & 63) as usize * 4 + 5) / 3;
                a2b_uu(&line[..nbytes.min(line.len())])?
            }
        };
        out.extend(decoded);
    }
    Some(out)
}

fn trim_bytes<'a>(data: &'a [u8], chars: &[u8]) -> &'a [u8] {
    let start = data.iter().position(|b| !chars.contains(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !chars.contains(b)).map_or(start, |p| p + 1);
    &data[start..end.max(start)]
}

/// The feed parser: `email.feedparser.FeedParser` with all input available.
struct Parser {
    input: Input,
    tree: Vec<Message>,
    msgstack: Vec<usize>,
    cur: Option<usize>,
    last: Option<usize>,
    headersonly: bool,
}

impl Parser {
    fn with_tree<T>(&mut self, f: impl FnOnce(&Tree) -> T) -> T {
        let tree = Tree { messages: std::mem::take(&mut self.tree), policy: Policy::Raw };
        let result = f(&tree);
        self.tree = tree.messages;
        result
    }

    fn new_message(&mut self) {
        let mut msg = Message::new();
        if let Some(cur) = self.cur {
            // `if self._cur`: a message without headers is false.
            if !self.tree[cur].headers.is_empty() && self.with_tree(|t| t.get_content_type(cur)) == "multipart/digest" {
                msg.default_type = "message/rfc822".into();
            }
        }
        self.tree.push(msg);
        let id = self.tree.len() - 1;
        if let Some(&parent) = self.msgstack.last() {
            match &mut self.tree[parent].payload {
                Payload::Parts(parts) => parts.push(id),
                p @ Payload::None => *p = Payload::Parts(vec![id]),
                Payload::Text(_) => {}
            }
        }
        self.msgstack.push(id);
        self.cur = Some(id);
        self.last = Some(id);
    }

    fn pop_message(&mut self) -> Option<usize> {
        let r = self.msgstack.pop();
        self.cur = self.msgstack.last().copied();
        r
    }

    fn cur(&self) -> usize {
        self.cur.expect("a current message")
    }

    fn set_payload(&mut self, text: String) {
        let cur = self.cur();
        self.tree[cur].payload = Payload::Text(text);
    }

    fn read_rest(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let line = self.input.readline();
            if line.is_empty() {
                break;
            }
            lines.push(line);
        }
        lines
    }

    fn parsegen(&mut self) -> Result<()> {
        self.new_message();
        let mut headers = Vec::new();
        loop {
            let line = self.input.readline();
            if line.is_empty() {
                break;
            }
            if !is_header_line(&line) {
                if !starts_with_newline(&line) {
                    self.input.unreadline(line);
                }
                break;
            }
            headers.push(line);
        }
        self.parse_headers(headers);
        if self.headersonly {
            let lines = self.read_rest();
            self.set_payload(lines.concat());
            return Ok(());
        }
        let cur = self.cur();
        let ctype = self.with_tree(|t| t.get_content_type(cur));
        if ctype == "message/delivery-status" {
            loop {
                self.input.eofstack.push(Matcher::Blank);
                self.parsegen()?;
                self.pop_message();
                self.input.eofstack.pop();
                let _ = self.input.readline();
                let line = self.input.readline();
                if line.is_empty() {
                    break;
                }
                self.input.unreadline(line);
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
            let boundary = self.with_tree(|t| t.get_boundary(cur))?;
            let Some(boundary) = boundary else {
                let lines = self.read_rest();
                self.set_payload(lines.concat());
                return Ok(());
            };
            let separator = format!("--{}", boundary);
            let mut capturing_preamble = true;
            let mut preamble: Vec<String> = Vec::new();
            let mut linesep = false;
            let mut close_boundary_seen = false;
            loop {
                let line = self.input.readline();
                if line.is_empty() {
                    break;
                }
                if let Some(mo) = boundary_match(&line, &separator) {
                    if mo.end {
                        close_boundary_seen = true;
                        linesep = mo.linesep;
                        break;
                    }
                    if capturing_preamble {
                        if !preamble.is_empty() {
                            let last = preamble.len() - 1;
                            preamble[last] = strip_eol(&preamble[last]).to_string();
                            self.tree[cur].preamble = Some(preamble.concat());
                        }
                        capturing_preamble = false;
                        self.input.unreadline(line);
                        continue;
                    }
                    loop {
                        let line = self.input.readline();
                        if boundary_match(&line, &separator).is_none() {
                            self.input.unreadline(line);
                            break;
                        }
                    }
                    self.input.eofstack.push(Matcher::Boundary(separator.clone()));
                    self.parsegen()?;
                    let last = self.last.expect("a last message");
                    if self.with_tree(|t| t.get_content_maintype(last)) == "multipart" {
                        let epilogue = self.tree[last].epilogue.clone();
                        match epilogue.as_deref() {
                            Some("") => self.tree[last].epilogue = None,
                            Some(e) => self.tree[last].epilogue = Some(strip_eol(e).to_string()),
                            None => {}
                        }
                    } else if let Payload::Text(payload) = &self.tree[last].payload {
                        let stripped = strip_eol(payload).to_string();
                        self.tree[last].payload = Payload::Text(stripped);
                    }
                    self.input.eofstack.pop();
                    self.pop_message();
                    self.last = self.cur;
                } else {
                    preamble.push(line);
                }
            }
            if capturing_preamble {
                self.set_payload(preamble.concat());
                let _ = self.read_rest();
                self.tree[cur].epilogue = Some(String::new());
                return Ok(());
            }
            if !close_boundary_seen {
                return Ok(());
            }
            let mut epilogue: Vec<String> = if linesep { vec![String::new()] } else { Vec::new() };
            epilogue.extend(self.read_rest());
            if let Some(first) = epilogue.first_mut() {
                let stripped = if let Some(r) = first.strip_prefix("\r\n") {
                    r
                } else if let Some(r) = first.strip_prefix('\r').or_else(|| first.strip_prefix('\n')) {
                    r
                } else {
                    first.as_str()
                };
                *first = stripped.to_string();
            }
            self.tree[cur].epilogue = Some(epilogue.concat());
            return Ok(());
        }
        let lines = self.read_rest();
        self.set_payload(lines.concat());
        Ok(())
    }

    fn set_raw(&mut self, lines: &[String]) {
        // `Compat32.header_source_parse`
        let first = &lines[0];
        let i = first.find(':').expect("a header line has a colon");
        let name = first[..i].to_string();
        let mut value = first[i + 1..].to_string();
        for l in &lines[1..] {
            value.push_str(l);
        }
        let value = value.trim_start_matches([' ', '\t', '\r', '\n']).trim_end_matches(['\r', '\n']).to_string();
        let cur = self.cur();
        self.tree[cur].headers.push((name, value));
    }

    fn parse_headers(&mut self, lines: Vec<String>) {
        let mut lastheader = false;
        let mut lastvalue: Vec<String> = Vec::new();
        let n = lines.len();
        for (lineno, line) in lines.into_iter().enumerate() {
            if line.starts_with(' ') || line.starts_with('\t') {
                if !lastheader {
                    continue;
                }
                lastvalue.push(line);
                continue;
            }
            if lastheader {
                self.set_raw(&lastvalue);
                lastheader = false;
                lastvalue.clear();
            }
            if line.starts_with("From ") {
                if lineno == 0 {
                    continue;
                } else if lineno == n - 1 {
                    self.input.unreadline(line);
                    return;
                } else {
                    continue;
                }
            }
            match line.find(':') {
                Some(0) => continue,
                Some(_) => {
                    lastheader = true;
                    lastvalue = vec![line];
                }
                None => unreachable!("_parse_headers fed line with no : and no leading WS"),
            }
        }
        if lastheader {
            self.set_raw(&lastvalue);
        }
    }
}

/// Parses a message from text; `headersonly` is the mode of `HeaderParser`.
pub fn parse(text: &str, headersonly: bool) -> Result<Tree> {
    let mut parser = Parser {
        input: Input { lines: split_lines(text).into(), eofstack: Vec::new() },
        tree: Vec::new(),
        msgstack: Vec::new(),
        cur: None,
        last: None,
        headersonly,
    };
    parser.parsegen()?;
    Ok(Tree { messages: parser.tree, policy: Policy::Raw })
}
