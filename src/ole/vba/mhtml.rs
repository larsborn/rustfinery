//! What `_mhtml_containers` needs of Python's `email` package: `email.message_from_bytes` with the
//! loose header pattern that refinery installs, `Message.walk`, `get_payload(decode=True)` and
//! `get_filename`, for the compat32 policy.
//!
//! Lines are bytes here; Python decodes the input as ASCII with `surrogateescape`, which keeps
//! every byte. Not ported: uuencoded payloads (the payload is returned as stored), and header
//! values with bytes outside of ASCII, whose characters become U+FFFD here (Python builds a
//! `Header` object for them).

use super::containers::b64decode;

/// A message of the parse tree.
#[derive(Default)]
struct Message {
    headers: Vec<(String, String)>,
    default_type: Option<&'static str>,
    payload: Vec<u8>,
    parts: Vec<Message>,
    is_multipart: bool,
}

/// The parse failed with an exception, which `_mhtml_containers` catches.
struct Failure;

type Res<T> = Result<T, Failure>;

fn header_value(raw: &[u8]) -> String {
    raw.iter().map(|&b| if b < 0x80 { b as char } else { '\u{FFFD}' }).collect()
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

/// `utils.unquote`
fn unquote(s: &str) -> String {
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

/// `utils.quote`
fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `_parseparam`
fn parse_params(value: &str) -> Vec<String> {
    let mut s = format!(";{}", value);
    let mut plist = Vec::new();
    while s.starts_with(';') {
        s = s[1..].to_string();
        let count = |text: &str, end: usize| -> usize {
            let part = &text[..end];
            part.matches('"').count() - part.matches("\\\"").count()
        };
        let mut end = s.find(';').map(|e| e as isize).unwrap_or(-1);
        while end > 0 && count(&s, end as usize) % 2 == 1 {
            end = match s[end as usize + 1..].find(';') {
                Some(k) => (end as usize + 1 + k) as isize,
                None => -1,
            };
        }
        let end = if end < 0 { s.len() } else { end as usize };
        let mut f = s[..end].to_string();
        if let Some(i) = f.find('=') {
            f = format!("{}={}", py_strip(&f[..i]).to_lowercase(), py_strip(&f[i + 1..]));
        }
        plist.push(py_strip(&f).to_string());
        s = s[end..].to_string();
    }
    plist
}

/// A parameter value: a plain (quoted) string or an RFC 2231 triple.
enum ParamValue {
    Plain(String),
    /// The charset and the value; the language is not used.
    Extended(Option<String>, String),
}

/// `urllib.parse.unquote(s, encoding='latin-1')`
fn percent_unquote_latin1(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::new();
    let mut k = 0;
    while k < bytes.len() {
        if bytes[k] == b'%' {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(&a), Some(&b)) = (bytes.get(k + 1), bytes.get(k + 2)) {
                if let (Some(h), Some(l)) = (hex(a), hex(b)) {
                    out.push(char::from_u32(h * 16 + l).unwrap_or('\u{FFFD}'));
                    k += 3;
                    continue;
                }
            }
        }
        let c = s[k..].chars().next().unwrap_or('\u{FFFD}');
        out.push(c);
        k += c.len_utf8();
    }
    out
}

/// `utils.decode_params`
fn decode_params(params: Vec<(String, String)>) -> Res<Vec<(String, ParamValue)>> {
    let mut out: Vec<(String, ParamValue)> = Vec::new();
    let mut iter = params.into_iter();
    if let Some((name, value)) = iter.next() {
        out.push((name, ParamValue::Plain(value)));
    }
    let mut rfc2231: Vec<(String, Vec<(Option<u64>, String, bool)>)> = Vec::new();
    for (name, value) in iter {
        let encoded = name.ends_with('*');
        let value = unquote(&value);
        // rfc2231_continuation = r'^(?P<name>\w+)\*((?P<num>[0-9]+)\*?)?$' (ASCII)
        let continuation = (|| {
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
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some((base.to_string(), Some(digits.parse::<u64>().unwrap_or(u64::MAX))))
        })();
        match continuation {
            Some((base, num)) => match rfc2231.iter_mut().find(|(n, _)| *n == base) {
                Some((_, list)) => list.push((num, value, encoded)),
                None => rfc2231.push((base, vec![(num, value, encoded)])),
            },
            None => out.push((name, ParamValue::Plain(format!("\"{}\"", quote(&value))))),
        }
    }
    for (name, mut continuations) in rfc2231 {
        let has_none = continuations.iter().any(|c| c.0.is_none());
        let has_num = continuations.iter().any(|c| c.0.is_some());
        if has_none && has_num && continuations.len() > 1 {
            // sorting None with int raises TypeError
            return Err(Failure);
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
                out.push((name, ParamValue::Extended(None, format!("\"{}\"", value))));
            } else {
                let charset = Some(parts[0].to_string()).filter(|s| !s.is_empty());
                out.push((name, ParamValue::Extended(charset, format!("\"{}\"", parts[2]))));
            }
        } else {
            out.push((name, ParamValue::Plain(format!("\"{}\"", value))));
        }
    }
    Ok(out)
}

impl Message {
    fn get(&self, name: &str) -> Option<&str> {
        let name = name.to_lowercase();
        self.headers.iter().find(|(k, _)| k.to_lowercase() == name).map(|(_, v)| v.as_str())
    }

    /// `get_param(param, missing, header)` followed by `collapse_rfc2231_value`.
    fn get_param(&self, param: &str, header: &str) -> Res<Option<String>> {
        let Some(value) = self.get(header) else { return Ok(None) };
        let mut params = Vec::new();
        for p in parse_params(value) {
            match p.split_once('=') {
                Some((name, val)) => params.push((py_strip(name).to_string(), py_strip(val).to_string())),
                None => params.push((py_strip(&p).to_string(), String::new())),
            }
        }
        for (k, v) in decode_params(params)? {
            if k.to_lowercase() == param.to_lowercase() {
                return Ok(Some(match v {
                    ParamValue::Plain(v) => unquote(&unquote(&v)),
                    ParamValue::Extended(charset, v) => {
                        let raw = unquote(&unquote(&v));
                        let charset = charset.unwrap_or_else(|| "us-ascii".to_string());
                        // bytes(rawval, 'raw-unicode-escape')
                        let mut bytes = Vec::new();
                        for c in raw.chars() {
                            let n = c as u32;
                            if n < 0x100 {
                                bytes.push(n as u8);
                            } else if n < 0x10000 {
                                bytes.extend(format!("\\u{:04x}", n).bytes());
                            } else {
                                bytes.extend(format!("\\U{:08x}", n).bytes());
                            }
                        }
                        match crate::ole::text::decode(&bytes, &charset) {
                            Some(text) => text,
                            None => return Err(Failure),
                        }
                    }
                }));
            }
        }
        Ok(None)
    }

    fn get_content_type(&self) -> String {
        let Some(value) = self.get("content-type") else {
            return self.default_type.unwrap_or("text/plain").to_string();
        };
        let ctype = py_strip(value.split(';').next().unwrap_or("")).to_lowercase();
        if ctype.matches('/').count() != 1 {
            return "text/plain".to_string();
        }
        ctype
    }

    fn get_content_maintype(&self) -> String {
        self.get_content_type().split('/').next().unwrap_or("").to_string()
    }

    fn get_boundary(&self) -> Res<Option<String>> {
        Ok(self.get_param("boundary", "content-type")?.map(|b| b.trim_end_matches(|c: char| c.is_whitespace()).to_string()))
    }

    fn get_filename(&self) -> Res<Option<String>> {
        let value = match self.get_param("filename", "content-disposition")? {
            Some(value) => Some(value),
            None => self.get_param("name", "content-type")?,
        };
        Ok(value.map(|v| py_strip(&v).to_string()))
    }

    /// `get_payload(decode=True)` for a part that is not multipart.
    fn decoded_payload(&self) -> Vec<u8> {
        let cte = py_strip(self.get("content-transfer-encoding").unwrap_or("")).to_lowercase();
        let payload = &self.payload;
        match cte.as_str() {
            "quoted-printable" => a2b_qp(payload),
            "base64" => {
                let joined: Vec<u8> = split_lines(payload).into_iter().flat_map(|line| strip_eol(line).to_vec()).collect();
                decode_b(&joined)
            }
            _ => payload.clone(),
        }
    }
}

/// `binascii.a2b_qp`
fn a2b_qp(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut k = 0;
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    while k < data.len() {
        if data[k] == b'=' {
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
            } else if k + 1 < data.len() && hex(data[k]).is_some() && hex(data[k + 1]).is_some() {
                out.push(hex(data[k]).unwrap() << 4 | hex(data[k + 1]).unwrap());
                k += 2;
            } else {
                out.push(b'=');
            }
        } else {
            out.push(data[k]);
            k += 1;
        }
    }
    out
}

/// Strict `base64.b64decode(validate=True)` succeeds.
fn strict_base64_ok(data: &[u8]) -> bool {
    let body_len = data.iter().rposition(|&b| b != b'=').map_or(0, |k| k + 1);
    let (body, pads) = data.split_at(body_len);
    if !body.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
        return false;
    }
    match (body.len() % 4, pads.len()) {
        (0, 0) => true,
        (2, 2) | (3, 1) => true,
        _ => false,
    }
}

/// `email._encoded_words.decode_b`
fn decode_b(encoded: &[u8]) -> Vec<u8> {
    let pad_err = encoded.len() % 4;
    let mut padded = encoded.to_vec();
    if pad_err != 0 {
        padded.extend_from_slice(&b"==="[..4 - pad_err]);
    }
    if strict_base64_ok(&padded) {
        if let Ok(out) = b64decode(&padded) {
            return out;
        }
    }
    if let Ok(out) = b64decode(encoded) {
        return out;
    }
    let mut padded = encoded.to_vec();
    padded.extend_from_slice(b"==");
    match b64decode(&padded) {
        Ok(out) => out,
        Err(_) => encoded.to_vec(),
    }
}

/// `StringIO(newline='').readlines()`: lines with their line ends `\r\n`, `\r` or `\n`.
fn split_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k < data.len() {
        match data[k] {
            b'\n' => {
                lines.push(&data[start..k + 1]);
                k += 1;
                start = k;
            }
            b'\r' => {
                let end = if data.get(k + 1) == Some(&b'\n') { k + 2 } else { k + 1 };
                lines.push(&data[start..end]);
                k = end;
                start = k;
            }
            _ => k += 1,
        }
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    lines
}

fn eol_len(line: &[u8]) -> usize {
    if line.ends_with(b"\r\n") {
        2
    } else if line.ends_with(b"\r") || line.ends_with(b"\n") {
        1
    } else {
        0
    }
}

fn strip_eol(line: &[u8]) -> &[u8] {
    &line[..line.len() - eol_len(line)]
}

/// The loose `headerRE` of refinery: `^(From |[\041-\071\073-\176]{1,}:?|[\t ])`
fn header_match(line: &[u8]) -> bool {
    match line.first() {
        Some(b'\t') | Some(b' ') => true,
        Some(&b) => (0x21..=0x39).contains(&b) || (0x3B..=0x7E).contains(&b),
        None => false,
    }
}

/// `boundarymatch` of `_parsegen`: whether the line is a boundary, and whether it is the end.
fn boundary_match(line: &[u8], separator: &[u8]) -> Option<(bool, bool)> {
    let rest = line.strip_prefix(separator)?;
    let (end, rest) = match rest.strip_prefix(b"--") {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let ws = rest.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    // A line holds at most one line end, at its end.
    match &rest[ws..] {
        b"" => Some((end, false)),
        b"\n" | b"\r" | b"\r\n" => Some((end, true)),
        _ => None,
    }
}

/// `BufferedSubFile` with its stack of false-EOF matchers.
struct Input<'a> {
    lines: Vec<&'a [u8]>,
    pos: usize,
    /// Lines pushed back by `unreadline`; the last one is read first.
    pushed: Vec<&'a [u8]>,
    eofstack: Vec<Vec<u8>>,
}

impl<'a> Input<'a> {
    fn readline(&mut self) -> Option<&'a [u8]> {
        let line = match self.pushed.last() {
            Some(line) => *line,
            None => *self.lines.get(self.pos)?,
        };
        for separator in self.eofstack.iter().rev() {
            if boundary_match(line, separator).is_some() {
                return None;
            }
        }
        if self.pushed.pop().is_none() {
            self.pos += 1;
        }
        Some(line)
    }

    fn unreadline(&mut self, line: &'a [u8]) {
        self.pushed.push(line);
    }
}

fn header_source_parse(lines: &[&[u8]]) -> (String, String) {
    let first = header_value(lines[0]);
    let (name, value) = first.split_once(':').unwrap_or((&first, ""));
    // `''.join((value, *sourcelines[1:])).lstrip(' \t\r\n')`, then `rstrip('\r\n')`
    let mut value = value.to_string();
    for line in &lines[1..] {
        value.push_str(&header_value(line));
    }
    let value = value.trim_start_matches([' ', '\t', '\r', '\n']);
    (name.to_string(), value.trim_end_matches(['\r', '\n']).to_string())
}

/// `_parse_headers`; returns whether parsing stopped at a unix-from line at the end.
fn parse_headers<'a>(message: &mut Message, input: &mut Input<'a>, lines: &[&'a [u8]]) -> Res<()> {
    let mut last: Vec<&[u8]> = Vec::new();
    for (lineno, line) in lines.iter().enumerate() {
        if line[0] == b' ' || line[0] == b'\t' {
            if !last.is_empty() {
                last.push(line);
            }
            continue;
        }
        if !last.is_empty() {
            message.headers.push(header_source_parse(&last));
            last.clear();
        }
        if line.starts_with(b"From ") {
            if lineno == 0 {
                continue;
            } else if lineno == lines.len() - 1 {
                input.unreadline(line);
                return Ok(());
            } else {
                continue;
            }
        }
        match line.iter().position(|&b| b == b':') {
            Some(0) => continue,
            Some(_) => last.push(line),
            None => return Err(Failure), // AssertionError in _parse_headers
        }
    }
    if !last.is_empty() {
        message.headers.push(header_source_parse(&last));
    }
    Ok(())
}

/// `_parsegen` for one message.
fn parsegen(input: &mut Input, default_type: Option<&'static str>, depth: usize) -> Res<Message> {
    if depth > 200 {
        return Err(Failure); // RecursionError
    }
    let mut message = Message { default_type, ..Message::default() };
    let mut headers: Vec<&[u8]> = Vec::new();
    while let Some(line) = input.readline() {
        if !header_match(line) {
            if !matches!(line.first(), Some(b'\r') | Some(b'\n')) {
                input.unreadline(line);
            }
            break;
        }
        headers.push(line);
    }
    parse_headers(&mut message, input, &headers)?;
    let ctype = message.get_content_type();
    let maintype = message.get_content_maintype();
    if ctype == "message/delivery-status" || maintype == "message" {
        // A nested message; its payload is a list, which has no decoded payload.
        let child = parsegen(input, None, depth + 1)?;
        message.parts.push(child);
        message.is_multipart = true;
        return Ok(message);
    }
    if maintype == "multipart" {
        let child_default = if ctype == "multipart/digest" { Some("message/rfc822") } else { None };
        let Some(boundary) = message.get_boundary()? else {
            let mut payload = Vec::new();
            while let Some(line) = input.readline() {
                payload.extend_from_slice(line);
            }
            message.payload = payload;
            return Ok(message);
        };
        message.is_multipart = true;
        // A boundary with characters outside of ASCII cannot match a line of bytes; a line holds
        // at most one line end, so a separator that starts with two never matches.
        let separator: Vec<u8> =
            if boundary.is_ascii() { format!("--{}", boundary).into_bytes() } else { b"\n\n".to_vec() };
        let mut capturing_preamble = true;
        let mut preamble: Vec<u8> = Vec::new();
        let mut close_seen = false;
        loop {
            let Some(line) = input.readline() else { break };
            match boundary_match(line, &separator) {
                Some((true, _)) => {
                    close_seen = true;
                    break;
                }
                Some((false, _)) => {
                    if capturing_preamble {
                        capturing_preamble = false;
                        input.unreadline(line);
                        continue;
                    }
                    loop {
                        match input.readline() {
                            Some(next) if boundary_match(next, &separator).is_some() => continue,
                            Some(next) => {
                                input.unreadline(next);
                                break;
                            }
                            None => break,
                        }
                    }
                    input.eofstack.push(separator.clone());
                    let mut child = parsegen(input, child_default, depth + 1)?;
                    // The line end in front of a boundary belongs to the boundary; it is removed
                    // from the payload of the message that the parser created last.
                    let last = last_created(&mut child);
                    if last.get_content_maintype() != "multipart" && !last.is_multipart {
                        let n = eol_len(&last.payload);
                        let size = last.payload.len() - n;
                        last.payload.truncate(size);
                    }
                    input.eofstack.pop();
                    message.parts.push(child);
                }
                None => {
                    preamble.extend_from_slice(line);
                }
            }
        }
        if capturing_preamble {
            message.is_multipart = false;
            message.payload = preamble;
            while input.readline().is_some() {}
            return Ok(message);
        }
        if !close_seen {
            return Ok(message);
        }
        while input.readline().is_some() {}
        return Ok(message);
    }
    let mut payload = Vec::new();
    while let Some(line) = input.readline() {
        payload.extend_from_slice(line);
    }
    message.payload = payload;
    Ok(message)
}

/// `FeedParser._last` after a message was parsed: the message itself, or for a `message/*`
/// part, what its nested message leaves.
fn last_created(message: &mut Message) -> &mut Message {
    if message.is_multipart && message.get_content_maintype() != "multipart" && !message.parts.is_empty() {
        let k = message.parts.len() - 1;
        return last_created(&mut message.parts[k]);
    }
    message
}

fn walk<'m>(message: &'m Message, out: &mut Vec<&'m Message>) {
    out.push(message);
    for part in &message.parts {
        walk(part, out);
    }
}

/// The part of `_mhtml_containers` inside its `try`: the file names and decoded payloads of all
/// parts that are not multipart, in the order of `walk`; `None` when Python raises.
pub(super) fn payloads(data: &[u8]) -> Option<Vec<(Option<String>, Vec<u8>)>> {
    let start = data.iter().position(|b| !b"\r\n\t ".contains(b)).unwrap_or(data.len());
    let mut stripped = &data[start..];
    let mime = crate::structures::find(stripped, b"MIME", 0);
    let content = crate::structures::find(stripped, b"Content", 0);
    match (mime, content) {
        (Some(m), Some(c)) if m <= c => stripped = &stripped[m..],
        (_, Some(c)) => stripped = &stripped[c..],
        _ => {}
    }
    let mut input = Input { lines: split_lines(stripped), pos: 0, pushed: Vec::new(), eofstack: Vec::new() };
    let root = parsegen(&mut input, None, 0).ok()?;
    let mut messages = Vec::new();
    walk(&root, &mut messages);
    let mut result = Vec::new();
    for part in messages {
        if part.is_multipart {
            continue;
        }
        let payload = part.decoded_payload();
        if super::containers::is_mso_file(&payload) || payload.starts_with(&crate::ole::file::MAGIC) {
            let filename = part.get_filename().ok()?;
            result.push((filename, payload));
        }
    }
    Some(result)
}
