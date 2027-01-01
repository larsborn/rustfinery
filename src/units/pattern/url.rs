//! A port of the parts of `urllib.parse` that the units of this group use, for byte strings.

use crate::error::{Error, Result};

const USES_PARAMS: &[&[u8]] = &[
    b"", b"ftp", b"hdl", b"prospero", b"http", b"imap", b"https", b"shttp", b"rtsp", b"rtspu", b"sip", b"sips",
    b"mms", b"sftp", b"tel",
];

const USES_NETLOC: &[&[u8]] = &[
    b"", b"ftp", b"http", b"gopher", b"nntp", b"telnet", b"imap", b"wais", b"file", b"mms", b"https", b"shttp",
    b"snews", b"prospero", b"rtsp", b"rtspu", b"rsync", b"svn", b"svn+ssh", b"sftp", b"nfs", b"git", b"git+ssh",
    b"ws", b"wss", b"itms-services",
];

/// The result of `urlparse`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Parsed {
    pub scheme: Vec<u8>,
    pub netloc: Vec<u8>,
    pub path: Vec<u8>,
    pub params: Vec<u8>,
    pub query: Vec<u8>,
    pub fragment: Vec<u8>,
}

fn find(haystack: &[u8], needle: u8, start: usize) -> Option<usize> {
    haystack.get(start..)?.iter().position(|b| *b == needle).map(|k| k + start)
}

fn check_bracketed(netloc: &[u8]) -> Result<()> {
    let invalid = || Error::Value("Invalid IPv6 URL".into());
    let open = netloc.contains(&b'[');
    let close = netloc.contains(&b']');
    if open != close {
        return Err(invalid());
    }
    if !open {
        return Ok(());
    }
    let hostport = match netloc.iter().rposition(|b| *b == b'@') {
        Some(k) => &netloc[k + 1..],
        None => netloc,
    };
    let host = match hostport.iter().position(|b| *b == b'[') {
        Some(0) => {
            let bracketed = &hostport[1..];
            let end = bracketed.iter().position(|b| *b == b']').unwrap_or(bracketed.len());
            let port = bracketed.get(end + 1..).unwrap_or(&[]);
            if !port.is_empty() && port[0] != b':' {
                return Err(invalid());
            }
            &bracketed[..end]
        }
        Some(_) => return Err(invalid()),
        None => {
            let end = hostport.iter().position(|b| *b == b':').unwrap_or(hostport.len());
            &hostport[..end]
        }
    };
    let text = std::str::from_utf8(host).map_err(|_| invalid())?;
    if let Some(rest) = text.strip_prefix('v') {
        let valid = rest.split_once('.').is_some_and(|(version, address)| {
            !version.is_empty() && version.bytes().all(|b| b.is_ascii_hexdigit()) && !address.is_empty()
        });
        return if valid { Ok(()) } else { Err(Error::Value("IPvFuture address is invalid".into())) };
    }
    let address = text.split('%').next().unwrap_or("");
    match address.parse::<std::net::Ipv6Addr>() {
        Ok(_) => Ok(()),
        Err(_) => Err(Error::Value(format!("{} does not appear to be an IPv4 or IPv6 address", text))),
    }
}

/// `urllib.parse.urlparse` for a byte string; only ASCII is accepted, as in Python.
pub fn urlparse(url: &[u8]) -> Result<Parsed> {
    if !url.is_ascii() {
        return Err(Error::Value("'ascii' codec can't decode the URL: ordinal not in range(128)".into()));
    }
    // Leading control characters and spaces are removed, and so are tabs and line breaks.
    let start = url.iter().position(|b| *b > 0x20).unwrap_or(url.len());
    let cleaned: Vec<u8> = url[start..].iter().copied().filter(|b| !matches!(b, b'\t' | b'\r' | b'\n')).collect();
    let mut url: &[u8] = &cleaned;
    let mut parsed = Parsed::default();

    if let Some(k) = url.iter().position(|b| *b == b':') {
        let scheme_char = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
        if k > 0 && url[0].is_ascii_alphabetic() && url[..k].iter().all(scheme_char) {
            parsed.scheme = url[..k].to_ascii_lowercase();
            url = &url[k + 1..];
        }
    }
    if url.starts_with(b"//") {
        let mut delim = url.len();
        for c in b"/?#" {
            if let Some(k) = find(url, *c, 2) {
                delim = delim.min(k);
            }
        }
        parsed.netloc = url[2..delim].to_vec();
        url = &url[delim..];
        check_bracketed(&parsed.netloc)?;
    }
    if let Some(k) = url.iter().position(|b| *b == b'#') {
        parsed.fragment = url[k + 1..].to_vec();
        url = &url[..k];
    }
    if let Some(k) = url.iter().position(|b| *b == b'?') {
        parsed.query = url[k + 1..].to_vec();
        url = &url[..k];
    }
    if USES_PARAMS.contains(&parsed.scheme.as_slice()) && url.contains(&b';') {
        let from = url.iter().rposition(|b| *b == b'/').unwrap_or(0);
        if let Some(k) = find(url, b';', from) {
            parsed.params = url[k + 1..].to_vec();
            url = &url[..k];
        }
    }
    parsed.path = url.to_vec();
    Ok(parsed)
}

/// `urllib.parse.urlunparse`.
pub fn urlunparse(parsed: &Parsed) -> Vec<u8> {
    let mut url = parsed.path.clone();
    if !parsed.params.is_empty() {
        url.push(b';');
        url.extend_from_slice(&parsed.params);
    }
    let scheme = parsed.scheme.as_slice();
    if !parsed.netloc.is_empty() || (!scheme.is_empty() && USES_NETLOC.contains(&scheme) && !url.starts_with(b"//")) {
        let mut head = b"//".to_vec();
        head.extend_from_slice(&parsed.netloc);
        if !url.is_empty() && url[0] != b'/' {
            head.push(b'/');
        }
        head.extend_from_slice(&url);
        url = head;
    }
    if !scheme.is_empty() {
        let mut head = scheme.to_vec();
        head.push(b':');
        head.extend_from_slice(&url);
        url = head;
    }
    if !parsed.query.is_empty() {
        url.push(b'?');
        url.extend_from_slice(&parsed.query);
    }
    if !parsed.fragment.is_empty() {
        url.push(b'#');
        url.extend_from_slice(&parsed.fragment);
    }
    url
}

/// `urllib.parse.unquote_to_bytes`: replaces `%xx` escapes.
pub fn unquote(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    while k < data.len() {
        if data[k] == b'%' && k + 2 < data.len() && data[k + 1].is_ascii_hexdigit() && data[k + 2].is_ascii_hexdigit() {
            let digits = std::str::from_utf8(&data[k + 1..k + 3]).unwrap_or("00");
            out.push(u8::from_str_radix(digits, 16).unwrap_or(0));
            k += 3;
        } else {
            out.push(data[k]);
            k += 1;
        }
    }
    out
}

/// Replaces all occurrences of a byte string, or the first `count` if that is not zero.
pub fn replace(data: &[u8], old: &[u8], new: &[u8], count: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut k = 0;
    let mut done = 0;
    while k < data.len() {
        if (count == 0 || done < count) && data[k..].starts_with(old) && !old.is_empty() {
            out.extend_from_slice(new);
            k += old.len();
            done += 1;
        } else {
            out.push(data[k]);
            k += 1;
        }
    }
    out
}

/// The result of `urlparse` for text.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedText {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub params: String,
    pub query: String,
    pub fragment: String,
}

/// `_checknetloc`: refuses a host with characters that turn into a delimiter when the text is
/// normalized.
fn check_netloc_text(netloc: &str) -> Result<()> {
    use unicode_normalization::UnicodeNormalization;
    if netloc.is_ascii() {
        return Ok(());
    }
    let plain: String = netloc.chars().filter(|c| !matches!(c, '@' | ':' | '#' | '?')).collect();
    let normal: String = plain.nfkc().collect();
    if plain != normal && normal.contains(['/', '?', '#', '@', ':']) {
        return Err(Error::Value(format!(
            "netloc '{}' contains invalid characters under NFKC normalization",
            netloc
        )));
    }
    Ok(())
}

/// `urllib.parse.urlparse` for text, which may contain characters beyond ASCII.
pub fn urlparse_text(url: &str) -> Result<ParsedText> {
    // Leading control characters and spaces are removed, and so are tabs and line breaks.
    let cleaned: String =
        url.trim_start_matches(|c: char| c <= ' ').chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let mut url: &str = &cleaned;
    let mut parsed = ParsedText::default();

    if let Some(k) = url.find(':') {
        let scheme_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
        if k > 0 && url.as_bytes()[0].is_ascii_alphabetic() && url[..k].bytes().all(scheme_char) {
            parsed.scheme = url[..k].to_ascii_lowercase();
            url = &url[k + 1..];
        }
    }
    if url.starts_with("//") {
        let delim = url[2..].find(['/', '?', '#']).map_or(url.len(), |k| k + 2);
        parsed.netloc = url[2..delim].to_string();
        url = &url[delim..];
        check_bracketed(parsed.netloc.as_bytes())?;
    }
    if let Some((rest, fragment)) = url.split_once('#') {
        parsed.fragment = fragment.to_string();
        url = rest;
    }
    if let Some((rest, query)) = url.split_once('?') {
        parsed.query = query.to_string();
        url = rest;
    }
    check_netloc_text(&parsed.netloc)?;
    if USES_PARAMS.contains(&parsed.scheme.as_bytes()) && url.contains(';') {
        let from = url.rfind('/').unwrap_or(0);
        if let Some(k) = url[from..].find(';') {
            parsed.params = url[from + k + 1..].to_string();
            url = &url[..from + k];
        }
    }
    parsed.path = url.to_string();
    Ok(parsed)
}

/// `urllib.parse.unquote` for text: the escapes in every run of ASCII characters are replaced,
/// and the bytes that they stand for are decoded as UTF-8, where a sequence that is not valid
/// becomes the replacement character.
pub fn unquote_text(text: &str) -> String {
    if !text.contains('%') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let ascii = rest.find(|c: char| !c.is_ascii()).unwrap_or(rest.len());
        if ascii > 0 {
            out.push_str(&String::from_utf8_lossy(&unquote(rest[..ascii].as_bytes())));
        }
        rest = &rest[ascii..];
        let other = rest.find(|c: char| c.is_ascii()).unwrap_or(rest.len());
        out.push_str(&rest[..other]);
        rest = &rest[other..];
    }
    out
}

/// `urllib.parse.parse_qsl` for text with its default options: the fields of a query string
/// that have a value, in their order.
pub fn parse_qsl_text(query: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    if query.is_empty() {
        return fields;
    }
    for field in query.split('&') {
        let (name, value) = field.split_once('=').unwrap_or((field, ""));
        if !value.is_empty() {
            fields.push((unquote_text(&name.replace('+', " ")), unquote_text(&value.replace('+', " "))));
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_unparse() {
        let p = urlparse(b"HTTP://user@Example.com:80/a/b;p?q=1#f").unwrap();
        assert_eq!(p.scheme, b"http");
        assert_eq!(p.netloc, b"user@Example.com:80");
        assert_eq!(p.path, b"/a/b");
        assert_eq!(p.params, b"p");
        assert_eq!(p.query, b"q=1");
        assert_eq!(p.fragment, b"f");
        assert_eq!(urlunparse(&p), b"http://user@Example.com:80/a/b;p?q=1#f");
        assert_eq!(unquote(b"a%20b%2"), b"a b%2");
    }
}
