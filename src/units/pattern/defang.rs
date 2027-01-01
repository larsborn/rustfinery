//! `defang`: makes indicators harmless by wrapping dots and colons in brackets.

use std::sync::OnceLock;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::patterns;
use crate::pyre::{Flags, Regex};
use crate::unit::{Out, Unit};

use super::base::cached;
use super::url::{replace, urlparse, urlunparse};

const WHITELIST: &[&[u8]] = &[b"wscript.shell"];

fn protocol_escape(scheme: &[u8]) -> Option<&'static [u8]> {
    Some(match scheme.to_ascii_lowercase().as_slice() {
        b"http" => b"hxxp",
        b"https" => b"hxxps",
        b"ftp" => b"fxp",
        b"ftps" => b"fxps",
        _ => return None,
    })
}

struct Settings {
    url_only: bool,
    url_protocol: bool,
    dot_only: bool,
    quote_md: bool,
}

fn rpartition(data: &[u8], sep: u8) -> (&[u8], &[u8], &[u8]) {
    match data.iter().rposition(|b| *b == sep) {
        Some(k) => (&data[..k], &data[k..k + 1], &data[k + 1..]),
        None => (&[], &[], data),
    }
}

impl Settings {
    fn quote(&self, word: Vec<u8>) -> Vec<u8> {
        if !self.quote_md {
            return word;
        }
        let mut quoted = vec![b'`'];
        quoted.extend_from_slice(&word);
        quoted.push(b'`');
        quoted
    }

    fn replace_hostname(&self, hostname: &[u8]) -> Vec<u8> {
        let (user, atsgn, host) = rpartition(hostname, b'@');
        let (host, colon, port) = rpartition(host, b':');
        // Without a port, the host keeps its case.
        let (host, port) = if colon.is_empty() { (port.to_vec(), &[][..]) } else { (host.to_ascii_lowercase(), port) };
        if WHITELIST.contains(&host.as_slice()) {
            return hostname.to_vec();
        }
        // Split at dots, defanged or not.
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut rest: &[u8] = &host;
        let mut start = 0;
        let mut k = 0;
        while k < rest.len() {
            let width = if rest[k..].starts_with(b"[.]") {
                3
            } else if rest[k] == b'.' {
                1
            } else {
                k += 1;
                continue;
            };
            parts.push(&rest[start..k]);
            rest = &rest[k + width..];
            start = 0;
            k = 0;
        }
        parts.push(rest);
        if parts.len() == 1 {
            return hostname.to_vec();
        }
        let mut components = parts.iter().rev();
        let mut defanged: Vec<&[u8]> = vec![components.next().unwrap()];
        let mut separator: &[u8] = b"[.]";
        for part in components {
            defanged.push(separator);
            defanged.push(part);
            let tld = std::str::from_utf8(part).is_ok_and(|part| patterns::TLDS.contains(&part));
            separator = if tld { b"[.]" } else { b"." };
        }
        let mut out = Vec::with_capacity(hostname.len() + 8);
        out.extend_from_slice(user);
        out.extend_from_slice(atsgn);
        for part in defanged.iter().rev() {
            out.extend_from_slice(part);
        }
        out.extend_from_slice(colon);
        out.extend_from_slice(port);
        out
    }

    fn replace_url(&self, url: &[u8]) -> Result<Vec<u8>> {
        if url.is_empty() {
            return Ok(Vec::new());
        }
        let url = replace(url, b"[:]//", b"://", 1);
        let url = replace(&url, b"[.]", b".", 0);
        let (scheme, prefix): (u8, &[u8]) = if url.starts_with(b"://") {
            (0, b"tcp")
        } else if url.starts_with(b"//") {
            (1, b"tcp:")
        } else {
            (2, b"")
        };
        let mut prefixed = prefix.to_vec();
        prefixed.extend_from_slice(&url);
        let mut parsed = urlparse(&prefixed)?;
        parsed.path = self.process(&parsed.path)?;
        parsed.params = self.process(&parsed.params)?;
        parsed.query = self.process(&parsed.query)?;
        parsed.fragment = self.process(&parsed.fragment)?;
        if self.url_protocol && !parsed.scheme.is_empty() {
            if let Some(escaped) = protocol_escape(&parsed.scheme) {
                parsed.scheme = escaped.to_vec();
            }
        }
        if scheme < 2 {
            parsed.scheme.clear();
        }
        parsed.netloc = self.replace_hostname(&parsed.netloc);
        let mut url = urlunparse(&parsed);
        if scheme == 0 {
            url.insert(0, b':');
        }
        if !self.dot_only {
            url = replace(&url, b"://", b"[:]//", 0);
        }
        Ok(self.quote(url))
    }

    fn process(&self, data: &[u8]) -> Result<Vec<u8>> {
        let url = patterns::defanged().get("url").expect("the pattern exists").bin()?;
        let host = patterns::indicators().get("host").expect("the pattern exists").bin()?;
        let step = url.groups() + 1;
        let pieces = url.split(data, 0);
        let mut out = Vec::with_capacity(data.len() + data.len() / 8);
        for (k, piece) in pieces.iter().enumerate() {
            let piece = piece.unwrap_or(&[]);
            match k % step {
                0 if self.url_only => out.extend_from_slice(piece),
                0 => {
                    let text = host.sub_with(piece, 0, |m| Ok(self.quote(self.replace_hostname(m.as_bytes()))))?;
                    out.extend_from_slice(&text);
                }
                1 => out.extend_from_slice(&self.replace_url(piece)?),
                _ => {}
            }
        }
        Ok(out)
    }
}

/// Defangs all URL, domain and IPv4 address indicators in the input data by replacing the last
/// dot in the expression by `[.]`.
#[derive(Default)]
pub struct Defang;

impl Unit for Defang {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let settings = Settings {
            url_only: args.flag("url_only"),
            url_protocol: args.flag("url_protocol"),
            dot_only: args.flag("dot_only"),
            quote_md: args.flag("quote_md"),
        };
        out.emit(settings.process(&data.data)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        static HTTP: OnceLock<Regex> = OnceLock::new();
        static FTP: OnceLock<Regex> = OnceLock::new();
        let host = patterns::defanged().get("host").expect("the pattern exists").bin()?;
        let result = host.sub_with(&data.data, 0, |m| {
            let refanged = replace(m.as_bytes(), b"[.]", b".", 0);
            Ok(replace(&refanged, b"(.)", b".", 0))
        })?;
        let result = replace(&result, b"[:]//", b"://", 0);
        let result = replace(&result, b"[://]", b"://", 0);
        let result = cached(&HTTP, b"h..p(s?)://", Flags::NONE).sub(b"http\\1://", &result, 0)?;
        let result = cached(&FTP, b"fxp(s?)://", Flags::NONE).sub(b"ftp\\1://", &result, 0)?;
        out.emit(result);
        Ok(())
    }
}
