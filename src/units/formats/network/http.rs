use std::cell::RefCell;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::frame::ChunkIter;
use crate::unit::{Instance, Out, Shared, Unit};
use crate::value::Value;

/// Extracts HTTP payloads from reassembled TCP streams.
///
/// The filter collects all streams of a frame and hands them to `process` together with the
/// first one. The requests and responses themselves are parsed by the units `httprequest` and
/// `httpresponse`.
#[derive(Default)]
pub struct Http {
    streams: Rc<RefCell<Option<Vec<Chunk>>>>,
}

struct Request {
    url: Vec<u8>,
    src: Vec<u8>,
    dst: Vec<u8>,
}

/// The value of a variable as a byte string, as a chunk returns it for a key.
fn variable(chunk: &Chunk, name: &str) -> Option<Vec<u8>> {
    match chunk.meta.stored(name)? {
        Value::Str(text) => Some(text.as_bytes().to_vec()),
        Value::Bytes(bytes) => Some(bytes.clone()),
        other => Some(other.to_py_str().into_bytes()),
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

fn strip(data: &[u8]) -> &[u8] {
    let start = data.iter().position(|b| !is_space(*b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !is_space(*b)).map(|k| k + 1).unwrap_or(start);
    &data[start..end]
}

/// `bytes.splitlines()` without the line ends.
fn splitlines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut k = 0;
    while k < data.len() {
        match data[k] {
            b'\n' => {
                lines.push(&data[start..k]);
                k += 1;
                start = k;
            }
            b'\r' => {
                lines.push(&data[start..k]);
                k += if data.get(k + 1) == Some(&b'\n') { 2 } else { 1 };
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

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// `urllib.parse.urlunparse` for an `http` URL that only has a host and a path.
fn url(host: &[u8], path: &[u8]) -> Option<Vec<u8>> {
    if !host.is_ascii() || !path.is_ascii() {
        return None;
    }
    let mut url = b"http:".to_vec();
    if !host.is_empty() {
        url.extend_from_slice(b"//");
        url.extend_from_slice(host);
        if !path.is_empty() && path[0] != b'/' {
            url.push(b'/');
        }
    } else if path.starts_with(b"//") || path.is_empty() || path[0] == b'/' {
        url.extend_from_slice(b"//");
    }
    url.extend_from_slice(path);
    Some(url)
}

/// A port of `_parse_http_request`; `None` where the reference raises an exception.
fn parse_http_request(stream: &Chunk) -> Option<Request> {
    let dst = variable(stream, "dst")?;
    let (mut host, port): (Vec<u8>, Vec<u8>) = match dst.iter().rposition(|b| *b == b':') {
        Some(k) => (dst[..k].to_vec(), dst[k + 1..].to_vec()),
        None => (Vec::new(), dst.clone()),
    };
    let head = match find(&stream.data, b"\r\n\r\n") {
        Some(end) => &stream.data[..end],
        None => &stream.data[..],
    };
    let lines = splitlines(head);
    let mut headers = lines.into_iter();
    // The request line is split at its last run of white space, and what is before it at its
    // first one; both have to give two parts.
    let request = headers.next()?;
    let trimmed = &request[..request.iter().rposition(|b| !is_space(*b)).map(|k| k + 1).unwrap_or(0)];
    let cut = trimmed.iter().rposition(|b| is_space(*b))?;
    let path = &trimmed[..trimmed[..cut].iter().rposition(|b| !is_space(*b)).map(|k| k + 1)?];
    let begin = path.iter().position(|b| !is_space(*b))?;
    let path = &path[begin..];
    let cut = path.iter().position(|b| is_space(*b))?;
    let path = &path[cut..];
    let path = &path[path.iter().position(|b| !is_space(*b))?..];
    for header in headers {
        if header.is_empty() {
            break;
        }
        let Some(colon) = header.iter().position(|b| *b == b':') else { continue };
        let (name, value) = (&header[..colon], &header[colon + 1..]);
        if name.eq_ignore_ascii_case(b"host") {
            let value = strip(value);
            let p: &[u8] = match value.iter().position(|b| *b == b':') {
                Some(k) => {
                    host = value[..k].to_vec();
                    &value[k + 1..]
                }
                None => {
                    host = value.to_vec();
                    &[]
                }
            };
            if !p.is_empty() && p != &port[..] {
                return None;
            }
        }
    }
    let number = std::str::from_utf8(&port).ok().and_then(|text| crate::pyexpr::parse_int(text, 10).ok())?;
    if number != num_bigint::BigInt::from(80) {
        host.push(b':');
        host.extend_from_slice(&port);
    }
    Some(Request { url: url(&host, path)?, src: variable(stream, "src")?, dst })
}

/// The URL of a request that was sent from `src` to `dst`, for tests.
#[cfg(test)]
pub fn request_url(request: &[u8], dst: &[u8], src: &[u8]) -> Option<Vec<u8>> {
    let mut stream = Chunk::new(request.to_vec());
    stream.meta.set("src", Value::Bytes(src.to_vec()));
    stream.meta.set("dst", Value::Bytes(dst.to_vec()));
    parse_http_request(&stream).map(|request| request.url)
}

impl Unit for Http {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        let response = Instance::assemble("httpresponse", &[] as &[&str]).ok()?.handles(data);
        if response == Some(true) {
            return Some(true);
        }
        Instance::assemble("httprequest", &[] as &[&str]).ok()?.handles(data)
    }

    fn filter(&mut self, mut chunks: ChunkIter, _args: &Shared) -> ChunkIter {
        let streams = self.streams.clone();
        let mut collected: Vec<Chunk> = Vec::new();
        let mut done = false;
        Box::new(std::iter::from_fn(move || {
            if done {
                return None;
            }
            loop {
                match chunks.next() {
                    Some(Err(error)) => {
                        done = true;
                        return Some(Err(error));
                    }
                    Some(Ok(chunk)) => {
                        if !chunk.visible() {
                            return Some(Ok(chunk));
                        }
                        collected.push(chunk);
                    }
                    None => {
                        done = true;
                        let carrier = collected.first()?.clone();
                        *streams.borrow_mut() = Some(std::mem::take(&mut collected));
                        return Some(Ok(carrier));
                    }
                }
            }
        }))
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let streams = self.streams.borrow_mut().take().unwrap_or_else(|| vec![data.clone()]);
        let (mut x_reqt, mut x_resp) = (args.flag("requests"), args.flag("responses"));
        if !x_reqt && !x_resp {
            x_reqt = true;
            x_resp = true;
        }
        let mut p_resp = Instance::assemble("httpresponse", &[] as &[&str])?;
        let mut p_reqt = Instance::assemble("httprequest", &[] as &[&str])?;
        let mut requests: Vec<Request> = Vec::new();
        let mut responses: Vec<Chunk> = Vec::new();

        fn lookup(body: &mut Chunk, requests: &mut Vec<Request>) -> bool {
            let (src, dst) = (variable(body, "src"), variable(body, "dst"));
            let found = requests
                .iter()
                .position(|request| Some(&request.src) == dst.as_ref() && Some(&request.dst) == src.as_ref());
            match found {
                Some(k) => {
                    let request = requests.remove(k);
                    body.meta.set("url", Value::Bytes(request.url));
                    true
                }
                None => false,
            }
        }

        // A plain copy of the stream for the units that parse it.
        let bare = |stream: &Chunk| Chunk::new(stream.data.clone());
        let missing = |name: &str| Error::Key(format!("The meta variable {} is unknown.", name));

        for stream in &streams {
            if x_resp && p_resp.handles(&stream.data) == Some(true) {
                let acted = p_resp.act_on(&mut bare(stream));
                if let Some(Error::NotImplemented(what)) = acted.error {
                    return Err(Error::NotImplemented(what));
                }
                let Some(mut body) = acted.outputs.into_iter().next().filter(|_| acted.error.is_none()) else {
                    continue;
                };
                for name in ["src", "dst", "stream"] {
                    let value = stream.meta.stored(name).cloned().ok_or_else(|| missing(name))?;
                    body.meta.set(name, value);
                }
                if lookup(&mut body, &mut requests) {
                    out.emit_chunk(body);
                } else {
                    responses.push(body);
                }
            }
            if p_reqt.handles(&stream.data) == Some(true) {
                let Some(request) = parse_http_request(stream) else { continue };
                let (src, dst, url) = (request.src.clone(), request.dst.clone(), request.url.clone());
                requests.push(request);
                if !x_reqt {
                    continue;
                }
                let Some(number) = stream.meta.stored("stream").cloned() else { continue };
                let acted = p_reqt.act_on(&mut bare(stream));
                if let Some(Error::NotImplemented(what)) = acted.error {
                    return Err(Error::NotImplemented(what));
                }
                for mut body in acted.outputs {
                    body.meta.set("src", Value::Bytes(src.clone()));
                    body.meta.set("dst", Value::Bytes(dst.clone()));
                    body.meta.set("url", Value::Bytes(url.clone()));
                    body.meta.set("stream", number.clone());
                    out.emit_chunk(body);
                }
            }
        }

        while let Some(mut body) = responses.pop() {
            lookup(&mut body, &mut requests);
            out.emit_chunk(body);
        }
        Ok(())
    }
}
