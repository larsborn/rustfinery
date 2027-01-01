//! `httprequest`: parses an HTTP request and extracts its POST content.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::mime::{self, py_strip, unquote_to_bytes, Param};

/// Parse HTTP request data and extract POST content.
#[derive(Default)]
pub struct HttpRequest;

#[derive(PartialEq, Clone, Copy)]
enum Fmt {
    RawBody,
    UrlEncode,
    Multipart,
}

/// `bytes.splitlines()`.
fn splitlines(data: &[u8]) -> Vec<&[u8]> {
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

fn partition<'a>(data: &'a [u8], sep: &[u8]) -> (&'a [u8], bool, &'a [u8]) {
    match data.windows(sep.len()).position(|w| w == sep) {
        Some(k) => (&data[..k], true, &data[k + sep.len()..]),
        None => (data, false, &[]),
    }
}

/// The unit's own `_parseparam`: the first value only, which is all that `_parse_header` uses
/// here.
fn parse_header_key(line: &str) -> String {
    let s: Vec<char> = line.chars().collect();
    let count = |pat: &[char], end: usize| -> usize {
        let mut n = 0;
        let mut k = 0;
        while k + pat.len() <= end {
            if s[k..k + pat.len()] == *pat {
                n += 1;
                k += pat.len();
            } else {
                k += 1;
            }
        }
        n
    };
    let find = |start: usize| (start..s.len()).find(|&k| s[k] == ';');
    let mut end = find(0).map(|e| e as isize).unwrap_or(-1);
    while end > 0 && (count(&['"'], end as usize) - count(&['\\', '"'], end as usize)) % 2 == 1 {
        end = find(end as usize + 1).map(|e| e as isize).unwrap_or(-1);
    }
    let end = if end < 0 { s.len() } else { end as usize };
    let f: String = s[..end].iter().collect();
    py_strip(&f).to_string()
}

fn param_value(param: Param) -> Value {
    let opt = |s: Option<String>| s.map(Value::Str).unwrap_or(Value::None);
    match param {
        Param::Str(s) => Value::Str(s),
        Param::Tuple(c, l, v) => Value::Tuple(vec![opt(c), opt(l), Value::Str(v)]),
    }
}

fn truthy(param: &Option<Param>) -> bool {
    match param {
        None => false,
        Some(Param::Str(s)) => !s.is_empty(),
        Some(Param::Tuple(..)) => true,
    }
}

/// `urllib.parse.parse_qs(body, keep_blank_values=True)` on bytes.
fn parse_qs(qs: &[u8]) -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut out: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
    if qs.is_empty() {
        return out;
    }
    let unquote = |s: &[u8]| {
        let plus: Vec<u8> = s.iter().map(|&b| if b == b'+' { b' ' } else { b }).collect();
        unquote_to_bytes(&plus)
    };
    for name_value in qs.split(|b| *b == b'&') {
        if name_value.is_empty() {
            continue;
        }
        let (name, _, value) = partition(name_value, b"=");
        let (name, value) = (unquote(name), unquote(value));
        match out.iter_mut().find(|(k, _)| *k == name) {
            Some((_, values)) => values.push(value),
            None => out.push((name, vec![value])),
        }
    }
    out
}

fn utf8(data: &[u8]) -> Result<&str> {
    std::str::from_utf8(data).map_err(|e| Error::Value(format!("'utf-8' codec can't decode bytes: {}", e)))
}

impl Unit for HttpRequest {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let input = data.data.clone();
        let (head, _, body) = partition(&input, b"\r\n\r\n");
        let lines = splitlines(head);
        let Some((request, header_lines)) = lines.split_first() else {
            return Err(Error::Value("not enough values to unpack (expected at least 1, got 0)".into()));
        };
        let mut content_type: Option<String> = None;
        for line in header_lines {
            let line = utf8(line)?;
            if let Some((name, value)) = line.split_once(':') {
                if py_strip(name).to_lowercase() == "content-type" {
                    content_type = Some(py_strip(value).to_string());
                }
            }
        }
        let parts: Vec<&[u8]> = request.split(|b| b" \t\n\r\x0b\x0c".contains(b)).filter(|p| !p.is_empty()).collect();
        if parts.len() < 3 {
            return Err(Error::Value(format!(
                "not enough values to unpack (expected at least 3, got {})",
                parts.len()
            )));
        }
        let (method, path) = (parts[0].to_vec(), parts[1]);
        if parts.len() > 3 {
            args.log_warn("unexpected rest data while parsing HTTP request:");
        }
        let mut body: Vec<u8> = body.to_vec();
        let mut mode = Fmt::RawBody;
        if method == b"GET" && body.is_empty() {
            mode = Fmt::UrlEncode;
            // The reference takes the separator of `path.partition(B'?')`, not what follows it.
            body = if partition(path, b"?").1 { b"?".to_vec() } else { Vec::new() };
        }
        if matches!(&method[..], b"POST" | b"PATCH" | b"PUT") {
            if let Some(ct) = content_type.filter(|ct| !ct.is_empty()) {
                mode = match parse_header_key(&ct).as_str() {
                    "application/x-www-form-urlencoded" => Fmt::UrlEncode,
                    "multipart/form-data" => Fmt::Multipart,
                    _ => Fmt::RawBody,
                };
            }
        }
        let method_value = || Value::Bytes(method.clone());
        match mode {
            Fmt::RawBody => {
                out.emit_labelled(body, [("method", method_value())]);
            }
            Fmt::Multipart => {
                let (_, _, message_data) = partition(&input, b"\n");
                let parsed = mime::parse_bytes(message_data)?;
                for index in parsed.walk() {
                    let part = &parsed.messages[index];
                    let get_param = |name: &str| -> Result<Option<Param>> {
                        let value = part.get_param(name, "content-disposition")?;
                        if truthy(&value) {
                            return Ok(value);
                        }
                        let value = part.get_param(name, "content-type")?;
                        Ok(if truthy(&value) { value } else { None })
                    };
                    let Some(payload) = part.get_payload_decoded() else { continue };
                    if payload.is_empty() {
                        continue;
                    }
                    let mut meta = vec![("method", method_value())];
                    if let Some(value) = get_param("name")? {
                        meta.push(("name", param_value(value)));
                    }
                    if let Some(value) = get_param("filename")? {
                        meta.push(("file", param_value(value)));
                    }
                    out.emit_labelled(payload, meta);
                }
            }
            Fmt::UrlEncode => {
                for (key, values) in parse_qs(&body) {
                    for value in values {
                        let name = utf8(&key)?.to_string();
                        out.emit_labelled(value, [("name", Value::Str(name)), ("method", method_value())]);
                    }
                }
            }
        }
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        const PREFIXES: [&[u8]; 9] =
            [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"PATCH ", b"OPTIONS ", b"TRACE ", b"DELETE ", b"CONNECT "];
        Some(PREFIXES.iter().any(|p| data.starts_with(p)))
    }
}
