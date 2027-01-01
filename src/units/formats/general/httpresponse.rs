//! `httpresponse`: parses an HTTP response as `http.client.HTTPResponse` does.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Instance, Out, Unit};
use crate::value::Value;

use super::mime;

/// Parses HTTP response text, as you would obtain from a packet dump.
#[derive(Default)]
pub struct HttpResponse;

const MAXLINE: usize = 65536;
const MAXHEADERS: usize = 100;

/// `refinery.lib.structures.MemoryFile` as far as `HTTPResponse` reads it.
struct MemoryFile<'a> {
    data: &'a [u8],
    cursor: usize,
}

impl MemoryFile<'_> {
    fn readline(&mut self, size: usize) -> &[u8] {
        let beginning = self.cursor;
        let end = beginning + size;
        let stop = end.min(self.data.len());
        let found = if beginning < stop { self.data[beginning..stop].iter().position(|b| *b == b'\n') } else { None };
        self.cursor = match found {
            Some(p) => beginning + p + 1,
            None => end,
        };
        let a = beginning.min(self.data.len());
        let b = self.cursor.min(self.data.len());
        &self.data[a..b.max(a)]
    }

    /// `read(size)`; `None` reads everything.
    fn read(&mut self, size: Option<&BigInt>) -> Vec<u8> {
        let beginning = self.cursor;
        let end = match size {
            Some(size) if !size.is_negative() => {
                let size = size.to_usize().unwrap_or(usize::MAX);
                self.cursor.saturating_add(size).min(self.data.len())
            }
            _ => self.data.len(),
        };
        let result = if beginning < end { self.data[beginning..end].to_vec() } else { Vec::new() };
        self.cursor = end;
        result
    }
}

/// The errors of `http.client` that end the parsing, and `IncompleteRead`.
enum Failure {
    Error(Error),
    Incomplete { partial: Vec<u8>, expected: Option<BigInt> },
}

impl From<Error> for Failure {
    fn from(e: Error) -> Failure {
        Failure::Error(e)
    }
}

fn http_error(name: &str, message: impl Into<String>) -> Failure {
    Failure::Error(Error::Value(format!("{}: {}", name, message.into())))
}

/// Python's `str.isspace` for Latin-1 characters.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1f' | '\u{85}' | '\u{a0}')
}

/// Python's `int(text, base)` for text of Latin-1 characters.
fn py_int(text: &str, base: u32) -> Option<BigInt> {
    let t = text.trim_matches(is_space);
    let (negative, t) = match t.chars().next() {
        Some('+') => (false, &t[1..]),
        Some('-') => (true, &t[1..]),
        _ => (false, t),
    };
    let t = if base == 16 && (t.starts_with("0x") || t.starts_with("0X")) {
        let r = &t[2..];
        r.strip_prefix('_').unwrap_or(r)
    } else {
        t
    };
    if t.is_empty() || t.starts_with('_') || t.ends_with('_') || t.contains("__") {
        return None;
    }
    let digits: String = t.chars().filter(|c| *c != '_').collect();
    if !digits.chars().all(|c| c.is_digit(base)) {
        return None;
    }
    let value = BigInt::parse_bytes(digits.as_bytes(), base)?;
    Some(if negative { -value } else { value })
}

fn latin1(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

struct Response<'a> {
    fp: MemoryFile<'a>,
    closed: bool,
}

impl Response<'_> {
    /// `HTTPResponse._read_status`.
    fn read_status(&mut self) -> std::result::Result<(String, BigInt, String), Failure> {
        let line = latin1(self.fp.readline(MAXLINE + 1));
        if line.chars().count() > MAXLINE {
            return Err(http_error("LineTooLong", "got more than 65536 bytes when reading status line"));
        }
        if line.is_empty() {
            return Err(http_error("RemoteDisconnected", "Remote end closed connection without response"));
        }
        let words: Vec<&str> = line.split(is_space).filter(|w| !w.is_empty()).collect();
        let (version, status) = match words.len() {
            0 => (String::new(), String::new()),
            1 => (String::new(), String::new()),
            _ => (words[0].to_string(), words[1].to_string()),
        };
        if !version.starts_with("HTTP/") {
            return Err(http_error("BadStatusLine", line.clone()));
        }
        let status = match py_int(&status, 10) {
            Some(s) if s >= BigInt::from(100) && s <= BigInt::from(999) => s,
            _ => return Err(http_error("BadStatusLine", line.clone())),
        };
        Ok((version, status, String::new()))
    }

    /// `http.client._read_headers`.
    fn read_headers(&mut self) -> std::result::Result<Vec<u8>, Failure> {
        let mut headers = Vec::new();
        let mut count = 0;
        loop {
            let line = self.fp.readline(MAXLINE + 1).to_vec();
            if line.len() > MAXLINE {
                return Err(http_error("LineTooLong", "got more than 65536 bytes when reading header line"));
            }
            headers.extend_from_slice(&line);
            count += 1;
            if count > MAXHEADERS {
                return Err(http_error("HTTPException", "got more than 100 headers"));
            }
            if line == b"\r\n" || line == b"\n" || line.is_empty() {
                break;
            }
        }
        Ok(headers)
    }

    /// `HTTPResponse._safe_read`.
    fn safe_read(&mut self, amt: &BigInt) -> std::result::Result<Vec<u8>, Failure> {
        let data = self.fp.read(Some(amt));
        if BigInt::from(data.len()) < *amt {
            let expected = amt - BigInt::from(data.len());
            return Err(Failure::Incomplete { partial: data, expected: Some(expected) });
        }
        Ok(data)
    }

    /// `HTTPResponse._read_chunked`.
    fn read_chunked(&mut self) -> std::result::Result<Vec<u8>, Failure> {
        let mut value: Vec<u8> = Vec::new();
        let mut chunk_left: Option<BigInt> = None;
        let wrap = |value: &Vec<u8>, failure: Failure| match failure {
            Failure::Incomplete { .. } => Failure::Incomplete { partial: value.clone(), expected: None },
            other => other,
        };
        loop {
            // _get_chunk_left
            let left = match chunk_left.take() {
                Some(left) if !left.is_zero() => left,
                previous => {
                    if previous.is_some() {
                        if let Err(f) = self.safe_read(&BigInt::from(2)) {
                            return Err(wrap(&value, f));
                        }
                    }
                    let line = self.fp.readline(MAXLINE + 1).to_vec();
                    if line.len() > MAXLINE {
                        return Err(http_error("LineTooLong", "got more than 65536 bytes when reading chunk size"));
                    }
                    let line = match line.iter().position(|b| *b == b';') {
                        Some(i) => &line[..i],
                        None => &line[..],
                    };
                    let parsed = if line.contains(&0) || !line.is_ascii() {
                        None
                    } else {
                        py_int(std::str::from_utf8(line).unwrap(), 16)
                    };
                    let Some(size) = parsed else {
                        self.closed = true;
                        return Err(Failure::Incomplete { partial: value, expected: None });
                    };
                    if size.is_zero() {
                        // _read_and_discard_trailer
                        loop {
                            let line = self.fp.readline(MAXLINE + 1).to_vec();
                            if line.len() > MAXLINE {
                                return Err(http_error(
                                    "LineTooLong",
                                    "got more than 65536 bytes when reading trailer line",
                                ));
                            }
                            if line.is_empty() || line == b"\r\n" || line == b"\n" {
                                break;
                            }
                        }
                        self.closed = true;
                        return Ok(value);
                    }
                    size
                }
            };
            match self.safe_read(&left) {
                Ok(data) => value.extend(data),
                Err(f) => return Err(wrap(&value, f)),
            }
            chunk_left = Some(BigInt::zero());
        }
    }

    /// `begin` and `read` of `HTTPResponse`: the headers and the body.
    fn run(&mut self) -> std::result::Result<(mime::Parsed, Vec<u8>), Failure> {
        let (version, status) = loop {
            let (version, status, _) = self.read_status()?;
            if status != BigInt::from(100) {
                break (version, status);
            }
            self.read_headers()?;
        };
        if !(version == "HTTP/1.0" || version == "HTTP/0.9" || version.starts_with("HTTP/1.")) {
            return Err(http_error("UnknownProtocol", format!("'{}'", version)));
        }
        let raw = self.read_headers()?;
        let headers = mime::parse_latin1(&raw)?;
        let root = &headers.messages[0];
        let chunked = root.get("transfer-encoding").is_some_and(|t| !t.is_empty() && t.to_lowercase() == "chunked");
        let mut length: Option<BigInt> = None;
        if let Some(text) = root.get("content-length") {
            if !text.is_empty() && !chunked {
                length = py_int(&text, 10).filter(|n| !n.is_negative());
            }
        }
        let s = status.to_i64().unwrap_or(0);
        if s == 204 || s == 304 || (100..200).contains(&s) {
            length = Some(BigInt::zero());
        }
        if self.closed {
            return Ok((headers, Vec::new()));
        }
        let body = if chunked {
            self.read_chunked()?
        } else {
            match length {
                None => self.fp.read(None),
                Some(length) => self.safe_read(&length)?,
            }
        };
        Ok((headers, body))
    }
}

impl Unit for HttpResponse {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let input = data.data.clone();
        let mut response = Response { fp: MemoryFile { data: &input, cursor: 0 }, closed: false };
        let (headers, payload) = match response.run() {
            Ok(result) => result,
            Err(Failure::Error(e)) => return Err(e),
            Err(Failure::Incomplete { partial, expected }) => {
                let expected = expected.map(|e| e.to_string()).unwrap_or_else(|| "None".to_string());
                return Err(Error::Partial {
                    message: format!("incomplete read: {} bytes processed, {} more expected", partial.len(), expected),
                    partial,
                });
            }
        };
        if let Some(date) = headers.messages[0].get("date") {
            if let Some(date) = datefix(&date) {
                if date.chars().count() == 19 {
                    out.emit_labelled(payload, [("date", Value::Str(date))]);
                    return Ok(());
                }
            }
        }
        out.emit(payload);
        Ok(())
    }

    fn handles(&self, data: &[u8]) -> Option<bool> {
        if !data.starts_with(b"HTTP/") {
            return Some(false);
        }
        let Some(&c) = data.get(5) else {
            // `data[5] in B'23'` raises an IndexError for a short input.
            return None;
        };
        if c == b'2' || c == b'3' {
            return Some(true);
        }
        if !matches!(data.get(5..8), Some(b"0.9") | Some(b"1.1") | Some(b"1.0")) {
            return Some(false);
        }
        data.get(8).map(|b| *b == 0x20)
    }
}

/// `value | datefix | str`, or `None` where that fails.
fn datefix(value: &str) -> Option<String> {
    let mut unit = Instance::assemble("datefix", &[] as &[&str]).ok()?;
    let outputs = unit.act(Chunk::new(value.as_bytes().to_vec())).ok()?;
    let mut joined = Vec::new();
    for output in outputs {
        joined.extend(output.data);
    }
    String::from_utf8(joined).ok()
}
