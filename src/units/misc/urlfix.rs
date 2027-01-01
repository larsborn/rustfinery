//! The unit `urlfix`, with what it needs of Python's `urllib.parse`.

use indexmap::IndexMap;

use crate::args::multibin::unquote_to_bytes;
use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::meta;
use crate::unit::{Out, Unit};
use crate::value::Value;

const USES_PARAMS: &[&str] = &[
    "", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp", "rtsp", "rtsps", "rtspu", "sip", "sips", "mms",
    "sftp", "tel",
];

/// The result of `urllib.parse.urlparse`.
#[derive(Debug, Default)]
struct Parsed {
    scheme: String,
    netloc: String,
    path: String,
    params: String,
    query: String,
    fragment: String,
}

fn invalid(message: &str) -> Error {
    Error::Value(message.to_string())
}

/// The check that `urllib.parse` makes for a host in brackets.
fn check_bracketed_netloc(netloc: &str) -> Result<()> {
    let hostname_and_port = netloc.rsplit('@').next().unwrap_or(netloc);
    let hostname = match hostname_and_port.split_once('[') {
        Some((before, bracketed)) => {
            if !before.is_empty() {
                return Err(invalid("Invalid IPv6 URL"));
            }
            let (hostname, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
            if !port.is_empty() && !port.starts_with(':') {
                return Err(invalid("Invalid IPv6 URL"));
            }
            hostname
        }
        None => hostname_and_port.split(':').next().unwrap_or(""),
    };
    if let Some(future) = hostname.strip_prefix('v') {
        // An address of a future version of the protocol: v[a-fA-F0-9]+\..+
        let digits = future.chars().take_while(char::is_ascii_hexdigit).count();
        let rest = &future[digits..];
        let valid = digits > 0 && rest.starts_with('.') && rest.len() > 1 && !rest[1..].contains('\n');
        if !valid {
            return Err(invalid("IPvFuture address is invalid"));
        }
        return Ok(());
    }
    let (address, zone) = match hostname.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (hostname, None),
    };
    if zone.map_or(false, |z| z.is_empty() || z.contains('/')) {
        return Err(invalid(&format!("'{}' does not appear to be an IPv4 or IPv6 address", hostname)));
    }
    if zone.is_none() && address.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(invalid("An IPv4 address cannot be in brackets"));
    }
    if address.parse::<std::net::Ipv6Addr>().is_err() {
        return Err(invalid(&format!("'{}' does not appear to be an IPv4 or IPv6 address", hostname)));
    }
    Ok(())
}

/// A port of `urllib.parse.urlparse`.
fn urlparse(url: &str) -> Result<Parsed> {
    let mut parsed = Parsed::default();
    let url = url.trim_start_matches(|c: char| c <= ' ');
    let mut url: String = url.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    if let Some(i) = url.find(':') {
        let head = &url[..i];
        let first = head.chars().next();
        if i > 0
            && first.map_or(false, |c| c.is_ascii_alphabetic())
            && head.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            parsed.scheme = head.to_ascii_lowercase();
            url = url[i + 1..].to_string();
        }
    }
    if url.starts_with("//") {
        let end = url[2..].find(|c| matches!(c, '/' | '?' | '#')).map_or(url.len(), |k| k + 2);
        parsed.netloc = url[2..end].to_string();
        url = url[end..].to_string();
        let (open, close) = (parsed.netloc.contains('['), parsed.netloc.contains(']'));
        if open != close {
            return Err(invalid("Invalid IPv6 URL"));
        }
        if open {
            check_bracketed_netloc(&parsed.netloc)?;
        }
    }
    if let Some((head, fragment)) = url.split_once('#') {
        parsed.fragment = fragment.to_string();
        url = head.to_string();
    }
    if let Some((head, query)) = url.split_once('?') {
        parsed.query = query.to_string();
        url = head.to_string();
    }
    if USES_PARAMS.contains(&parsed.scheme.as_str()) && url.contains(';') {
        let from = url.rfind('/').unwrap_or(0);
        if let Some(i) = url[from..].find(';').map(|k| k + from) {
            parsed.params = url[i + 1..].to_string();
            url.truncate(i);
        }
    }
    parsed.path = url;
    Ok(parsed)
}

/// Python's `urllib.parse.unquote`.
fn unquote(text: &str) -> String {
    if !text.contains('%') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if !run.is_empty() {
            out.push_str(&String::from_utf8_lossy(&unquote_to_bytes(run)));
            run.clear();
        }
    };
    for c in text.chars() {
        if c.is_ascii() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Python's `urllib.parse.quote` with its default arguments.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Python's `urllib.parse.parse_qsl` with its default arguments.
fn parse_qsl(query: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    for name_value in query.split('&') {
        if name_value.is_empty() {
            continue;
        }
        let (name, value) = name_value.split_once('=').unwrap_or((name_value, ""));
        if value.is_empty() {
            continue;
        }
        fields.push((unquote(&name.replace('+', " ")), unquote(&value.replace('+', " "))));
    }
    fields
}

/// Removes fragments, query strings, and parameters from input URLs.
#[derive(Default)]
pub struct Urlfix;

impl Unit for Urlfix {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let fix = |text: &str| quote(&unquote(text));
        let keep = args.count("keep");
        let text = std::str::from_utf8(&data.data).map_err(|e| {
            Error::Value(format!("'utf-8' codec can't decode the input: {}", e))
        })?;
        let parsed = urlparse(text)?;
        if parsed.scheme.is_empty() || parsed.netloc.is_empty() {
            // The documentation of the unit says that such a chunk is swallowed, but the
            // reference implementation emits an empty chunk for it; see PYTHON_BUGS.md.
            out.emit(Vec::new());
            return Ok(());
        }
        let mut query: IndexMap<String, String> = IndexMap::new();
        for (key, value) in parse_qsl(&parsed.query) {
            // The values are decoded a second time here; see PYTHON_BUGS.md.
            query.insert(key, unquote(&value));
        }
        let query_string = query.iter().map(|(key, value)| format!("{}={}", key, quote(value))).collect::<Vec<_>>().join("&");
        let fragment = if keep < 2 { String::new() } else { fix(&parsed.fragment) };
        let (params, query_string) = if keep < 1 { (String::new(), String::new()) } else { (fix(&parsed.params), query_string) };
        let mut path = fix(&parsed.path);
        if !params.is_empty() {
            path = format!("{};{}", path, params);
        }
        if !path.is_empty() && !path.starts_with('/') {
            path.insert(0, '/');
        }
        let mut url = format!("{}://{}{}", parsed.scheme, parsed.netloc.to_lowercase(), path);
        if !query_string.is_empty() {
            url.push('?');
            url.push_str(&query_string);
        }
        if !fragment.is_empty() {
            url.push('#');
            url.push_str(&fragment);
        }
        if !args.flag("meta") {
            out.emit(url.into_bytes());
            return Ok(());
        }
        let mut chunk = Chunk::new(url.into_bytes());
        for (key, value) in query {
            if meta::is_derived_name(&key) {
                return Err(Error::Value(format!(
                    "A unit attempted to set the meta variable \"{}\", but that name is reserved for a property that is derived from the chunk.",
                    key
                )));
            }
            chunk.meta.set(&key, Value::Str(value));
        }
        out.emit_chunk(chunk);
        Ok(())
    }
}
