//! `xtp`: extraction of indicators (URLs, addresses, domains, paths) with heuristic filters.

use std::collections::HashSet;

use crate::args::{Arg, Args};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::patterns::{self, Alphabet};
use crate::pyre::{Flags, Regex};
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::base::{self, Found, Options, Refined};
use super::url::urlparse;
use super::xtp_lib::{
    fnmatch, ipv4_is_global, ipv4_is_private, py_find, py_index, py_slice, weight_ioc, weight_path, WinPath,
};

/// Hosts that are not reported when the filter level is at least the given one.
const LEGITIMATE_HOSTS: &[(&str, u32)] = &[
    ("acm.org", 1),
    ("adobe.com", 1),
    ("aka.ms", 1),
    ("android.com", 1),
    ("apache.org", 1),
    ("apple.com", 1),
    ("archive.org", 2),
    ("azure.com", 1),
    ("baidu.com", 2),
    ("bootstrapcdn.com", 2),
    ("cdnjs.cloudflare.com", 4),
    ("comodo.net", 1),
    ("comodoca.com", 1),
    ("curl.haxx.se", 1),
    ("curl.se", 1),
    ("digicert.com", 1),
    ("dublincore.org", 1),
    ("example.com", 1),
    ("facebook.com", 4),
    ("fontawesome.com", 1),
    ("github.com", 3),
    ("globalsign.com", 1),
    ("globalsign.net", 1),
    ("godaddy.com", 1),
    ("golang.org", 1),
    ("google.com", 4),
    ("googleapis.com", 5),
    ("googleusercontent.com", 5),
    ("gov", 2),
    ("gstatic.com", 2),
    ("iana.org", 1),
    ("ietf.org", 1),
    ("intel.com", 1),
    ("jquery.com", 1),
    ("jsdelivr.net", 2),
    ("libssh.org", 1),
    ("live.com", 1),
    ("microsoft.com", 1),
    ("mozilla.org", 1),
    ("msdn.com", 1),
    ("msn.com", 1),
    ("newtonsoft.com", 3),
    ("nuget.org", 3),
    ("office.com", 1),
    ("office365.com", 2),
    ("openssl.org", 1),
    ("openssh.com", 1),
    ("openxmlformats.org", 1),
    ("oracle.com", 1),
    ("purl.org", 1),
    ("python.org", 1),
    ("readthedocs.io", 1),
    ("schema.org", 2),
    ("sectigo.com", 1),
    ("skype.com", 1),
    ("sourceforge.net", 4),
    ("stackoverflow.com", 1),
    ("sun.com", 1),
    ("sway-cdn.com", 1),
    ("sway-extensions.com", 1),
    ("symantec.com", 1),
    ("symauth.com", 1),
    ("symcb.com", 1),
    ("symcd.com", 1),
    ("sysinternals.com", 3),
    ("thawte.com", 1),
    ("unicode.org", 2),
    ("usertrust.com", 1),
    ("verisign.com", 1),
    ("w3.org", 1),
    ("wikipedia.org", 1),
    ("wolfram.com", 1),
    ("xml.org", 1),
    ("xmlsoap.org", 1),
    ("yahoo.com", 1),
    // Top level domains that are also file extensions.
    ("build", 4),
    ("data", 4),
    ("do", 4),
    ("help", 4),
    ("java", 4),
    ("md", 4),
    ("mov", 4),
    ("name", 4),
    ("py", 4),
    ("so", 4),
    ("sys", 4),
    ("zip", 4),
];

const DOMAIN_WHITELIST: &[&str] = &["system.net", "wscript.shell"];

const DEFAULT_PATTERNS: &[&str] = &["host", "url", "email"];

/// The character that closes what the given character opens.
fn bracketing(open: u8) -> Option<u8> {
    Some(match open {
        b'\'' => b'\'',
        b'"' => b'"',
        b'(' => b')',
        b'{' => b'}',
        b'[' => b']',
        b'<' => b'>',
        _ => return None,
    })
}

fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(value).into_owned()
}

fn is_identifier(part: &[u8]) -> bool {
    match part.first() {
        Some(c) if c.is_ascii_alphabetic() || *c == b'_' => part.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_'),
        _ => false,
    }
}

fn all_digits(part: &[u8]) -> bool {
    !part.is_empty() && part.iter().all(u8::is_ascii_digit)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    py_find(haystack, needle).is_some()
}

/// The regular expression for the masks on the command line: the indicators whose names match
/// one of the masks, as alternatives in named groups.
fn build_pattern(masks: &[String]) -> Result<Regex> {
    let indicators = patterns::indicators();
    let mut selected: HashSet<&str> = HashSet::new();
    for mask in masks {
        for name in indicators.names() {
            let display = patterns::normalize_to_identifier(name).replace('_', "-");
            if fnmatch(&display, mask) {
                if let Some(pattern) = indicators.get(name) {
                    selected.insert(pattern.name);
                }
            }
        }
    }
    // The reference collects the indicators in a set, which is ordered by hash values that
    // differ from run to run; here it is the order of their definition. See PYTHON_BUGS.md.
    let chosen: Vec<_> = indicators.members().filter(|p| selected.contains(p.name)).collect();
    if chosen.is_empty() {
        return Err(Error::Critical("The given mask does not match any known indicator pattern.".into()));
    }
    let internal = "__pathsep__";
    let shared = chosen.iter().filter(|p| p.str_pattern().contains(internal)).count() > 1;
    let mut joined = String::new();
    for (k, pattern) in chosen.iter().enumerate() {
        if k > 0 {
            joined.push('|');
        }
        let mut body = pattern.str_pattern().to_string();
        if shared {
            // The reference fails to compile two path patterns in one expression because they
            // define the same internal group; the groups are told apart here. See PYTHON_BUGS.md.
            body = body.replace(internal, &format!("__pathsep{}__", k));
        }
        joined.push_str(&format!("(?P<{}>{})", pattern.name, body));
    }
    Regex::new(joined.as_bytes(), Flags::DOTALL)
}

/// The parts of the data that the base class searches as UTF-16 encoded text. The base class
/// does not hand out the decoded buffer of a match, so it is found again here.
struct Utf16Regions {
    regions: Vec<(usize, usize, Vec<u8>)>,
}

impl Utf16Regions {
    fn new(options: &Options, data: &[u8]) -> Result<Utf16Regions> {
        let (min, max) = if options.len > 0 { (options.len, Some(options.len)) } else { (options.min, options.max) };
        let alphabet = Alphabet {
            repeat: ".\\0".into(),
            prefix: "(.?)".into(),
            suffix: String::new(),
            lower: min.max(1),
            upper: max.unwrap_or(0).max(0),
            prefix_min: 0,
            prefix_max: 0,
            suffix_min: 0,
            suffix_max: 0,
            token_size: 2,
        };
        let pattern = alphabet.build(Flags::DOTALL, "");
        let mut wrapped = b"(".to_vec();
        wrapped.extend_from_slice(pattern.bin_pattern());
        wrapped.push(b')');
        let regex = Regex::new(&wrapped, Flags::DOTALL)?;
        let mut regions = Vec::new();
        for zm in regex.find_iter(data, 0, usize::MAX) {
            let (mut a, mut b) = (zm.start(), zm.end());
            if zm.group(2).is_some_and(|prefix| !prefix.is_empty()) {
                a += 1;
                if data[a] != 0 {
                    b += 1;
                }
            }
            let b = b.min(data.len());
            regions.push((a, b, data[a..b].iter().step_by(2).copied().collect()));
        }
        Ok(Utf16Regions { regions })
    }

    /// The decoded buffer that a match is in, and where the match starts in it.
    fn locate(&self, found: &Found, value: &[u8]) -> Option<(&[u8], usize)> {
        for (a, b, decoded) in &self.regions {
            if *a <= found.start && found.end <= *b + 1 && (found.start - a) % 2 == 0 {
                let pos = (found.start - a) / 2;
                if decoded.get(pos..pos + value.len()) == Some(value) {
                    return Some((decoded, pos));
                }
            }
        }
        None
    }
}

/// Extracts indicators such as domain names, addresses, URLs and paths from the input data
/// and optionally filters these results heuristically.
#[derive(Default)]
pub struct Xtp {
    regex: Option<Regex>,
}

impl Xtp {
    fn check_host(&self, args: &Args, level: u32, host: &[u8], shown: &str) -> bool {
        let hl = text(host).to_lowercase();
        if DOMAIN_WHITELIST.contains(&hl.as_str()) {
            args.log_info(format!("excluding indicator because domain {} is forcefully ignored: {}", hl, shown));
            return false;
        }
        for (white, white_level) in LEGITIMATE_HOSTS {
            if level >= *white_level && (hl == *white || hl.ends_with(&format!(".{}", white))) {
                args.log_info(format!("excluding indicator because domain {} is whitelisted: {}", hl, shown));
                args.log_debug(format!("reduce level below {} to allow, current level is {}", white_level, level));
                return false;
            }
        }
        true
    }

    /// `_check_match`: the heuristics. `data` is the buffer that was searched and `pos` is
    /// where the match starts in it. Returns the indicator, or `None` if it is excluded.
    fn check_match(&self, args: &Args, data: &[u8], pos: usize, name: &str, full: &[u8]) -> Result<Option<Vec<u8>>> {
        let level = args.count("filter");
        let mut pos = pos as i64;
        // At the start of the data, this reads its last byte, as in the reference; see
        // PYTHON_BUGS.md.
        let term = bracketing(py_index(data, pos - 1)?);
        if std::str::from_utf8(full).is_err() {
            return Err(Error::Value("'utf-8' codec can't decode the indicator".into()));
        }
        let shown = text(full);
        let mut value = full;
        if let Some(term) = term {
            // The reference reuses the variable for the position of the match; all later checks
            // of the surrounding data therefore look at the wrong place. See PYTHON_BUGS.md.
            pos = value.iter().position(|b| *b == term).map_or(-1, |k| k as i64);
            if pos > 0 {
                value = &value[..pos as usize];
            }
        }
        if level == 0 {
            return Ok(Some(value.to_vec()));
        }
        let mut name = name;
        if name == "host" {
            name = if value.split(|b| *b == b'.').all(all_digits) {
                "ipv4"
            } else if !value.contains(&b'.') {
                "ipv6"
            } else {
                "domain"
            };
        }
        match name {
            "ipv4" => {
                let mut octets: Vec<u64> = Vec::new();
                for part in value.split(|b| *b == b'.') {
                    let number = std::str::from_utf8(part).ok().and_then(|p| p.parse::<u64>().ok());
                    octets.push(number.ok_or_else(|| {
                        Error::Value(format!("invalid literal for int() with base 10: {}", crate::value::bytes_repr(part)))
                    })?);
                }
                if octets.iter().filter(|o| **o == 0).count() >= 3 {
                    args.log_info(format!("excluding ipv4 because it contains many zeros: {}", shown));
                    return Ok(None);
                }
                if level > 2 && octets.iter().sum::<u64>() < 10 {
                    args.log_info(format!("excluding ipv4 because of low value ocets: {}", shown));
                    return Ok(None);
                }
                if octets[0] <= 5 * level as u64 {
                    let areas = [
                        py_slice(data, pos - 20, pos + 20, 1),
                        py_slice(data, pos * 2 - 40, pos * 2 + 40, 2),
                        py_slice(data, pos * 2 - 41, pos * 2 + 39, 2),
                    ];
                    for area in areas {
                        let check = area.to_ascii_lowercase();
                        if contains(&check, b"version") || contains(&check, b"build") {
                            args.log_info(format!("excluding ipv4 because it might be a version: {}", shown));
                            return Ok(None);
                        }
                    }
                }
                let small = octets.iter().filter(|o| **o < 10).count() as i64;
                if small > (4 - level as i64).max(0) {
                    args.log_info(format!("excluding ipv4 because it has too many small ocets: {}", shown));
                    return Ok(None);
                }
                let parsed: Vec<u64> =
                    full.split(|b| *b == b'.').filter_map(|p| std::str::from_utf8(p).ok()?.parse().ok()).collect();
                if parsed.len() != 4 || parsed.iter().any(|o| *o > 255) {
                    return Err(Error::Value(format!("'{}' does not appear to be an IPv4 or IPv6 address", shown)));
                }
                let ip = parsed.iter().fold(0u32, |ip, o| (ip << 8) | *o as u32);
                if !ipv4_is_global(ip) && (level >= 3 || !ipv4_is_private(ip)) {
                    args.log_info(format!("excluding ipv4 because it is not global: {}", shown));
                    return Ok(None);
                }
            }
            "url" | "socket" | "domain" | "subdomain" => {
                if level >= 2 {
                    if weight_ioc(value) < 0.6 {
                        args.log_info(format!("excluding indicator because with low score: {}", shown));
                        return Ok(None);
                    }
                    if name != "url" && value.len() > 0x100 {
                        args.log_info(format!("excluding indicator because it is too long: {}", shown));
                        return Ok(None);
                    }
                }
                let mut ioc = full.to_vec();
                if !contains(&ioc, b"://") {
                    ioc = [b"tcp://".as_slice(), full].concat();
                }
                let parts = urlparse(&ioc)?;
                // What precedes the first colon of the network location is taken for the host,
                // even if it is a user name; see PYTHON_BUGS.md.
                let host: &[u8] = parts.netloc.split(|b| *b == b':').next().unwrap_or(&[]);
                if !self.check_host(args, level, host, &shown) {
                    return Ok(None);
                }
                if name == "url" {
                    let scheme = parts.scheme.to_ascii_lowercase();
                    for p in [b"http".as_slice(), b"https", b"ftp", b"file", b"mailto"] {
                        if scheme.ends_with(p) {
                            let cut = py_find(&scheme, p).unwrap_or(0);
                            value = value.get(cut..).unwrap_or(&[]);
                            break;
                        }
                    }
                } else if name != "socket" {
                    if level >= 2 && matches!(py_index(data, pos - 1)?, b'/' | b'\\') {
                        return Ok(None);
                    }
                    let hostparts: Vec<&[u8]> = host.split(|b| *b == b'.').collect();
                    if level >= 2
                        && !hostparts.iter().all(|p| all_digits(p))
                        && hostparts.iter().all(|p| p.len() < 4)
                    {
                        args.log_info(format!("excluding host with too many short parts: {}", shown));
                        return Ok(None);
                    }
                    if level >= 3 {
                        let mixed = hostparts
                            .iter()
                            .filter(|p| p.iter().any(u8::is_ascii_uppercase) && p.iter().any(u8::is_ascii_lowercase))
                            .count();
                        if hostparts.len() <= 3 * mixed {
                            args.log_info(format!("excluding host with too many mixed case parts: {}", shown));
                            return Ok(None);
                        }
                    }
                    // These heuristics attempt to filter out member access to variables in
                    // scripts which can be mistaken for domains.
                    let uppercase = host.iter().filter(|c| c.is_ascii_uppercase()).count();
                    let lowercase = host.iter().filter(|c| c.is_ascii_lowercase()).count();
                    if lowercase > 0 && uppercase > 0 {
                        let caseratio = uppercase as f64 / lowercase as f64;
                        if 0.1 < caseratio && caseratio < 0.9 {
                            args.log_info(format!("excluding indicator with too much uppercase letters: {}", shown));
                            return Ok(None);
                        }
                    }
                    if hostparts.iter().all(|p| is_identifier(p)) {
                        if hostparts.len() == 2 && (hostparts[0] == b"this" || hostparts[0] == b"self") {
                            args.log_info(format!("excluding host that looks like a code snippet: {}", shown));
                            return Ok(None);
                        }
                        if hostparts.len() < 2 {
                            return Err(Error::Index("list index out of range".into()));
                        }
                        if hostparts[hostparts.len() - 2].len() < 3 {
                            args.log_info(format!("excluding host with too short root domain name: {}", shown));
                            return Ok(None);
                        }
                        if hostparts.iter().any(|p| p.starts_with(b"_")) {
                            args.log_info(format!("excluding host with underscores: {}", shown));
                            return Ok(None);
                        }
                        if hostparts[hostparts.len() - 1].len() > 3 {
                            // The dots of the prefix are not escaped, as in the reference.
                            let mut pattern = hostparts[..hostparts.len() - 1].join(&b'.');
                            pattern.extend_from_slice(b"(?:\\.\\w+)+");
                            let regex = Regex::new(&pattern, Flags::NONE)?;
                            let mut seen: HashSet<&[u8]> = HashSet::new();
                            for m in regex.find_iter(data, 0, usize::MAX) {
                                seen.insert(m.as_bytes());
                                if seen.len() > 2 {
                                    break;
                                }
                            }
                            if seen.len() > 2 {
                                args.log_debug(format!("excluding indicator that was already seen: {}", shown));
                                return Ok(None);
                            }
                        }
                    }
                }
            }
            "email" => {
                let at = value.iter().position(|b| *b == b'@');
                let host = at.map_or(&[][..], |k| &value[k + 1..]);
                if !self.check_host(args, level, host, &shown) {
                    return Ok(None);
                }
                let at = at.map_or(-1, |k| k as i64);
                let ix = value
                    .iter()
                    .position(u8::is_ascii_alphabetic)
                    .ok_or_else(|| Error::Index("index out of range".into()))?;
                return Ok(if at - (ix as i64) < 3 { None } else { Some(value[ix..].to_vec()) });
            }
            "path" | "winpath" | "nixpath" => {
                let size = value.len();
                if level >= 2 && 12 * value.iter().filter(|b| **b == b' ').count() > size {
                    args.log_info(format!("excluding path because it contains too many spaces: {}", shown));
                    return Ok(None);
                }
                if size < 8 {
                    args.log_info(format!("excluding path because it is too short: {}", shown));
                    return Ok(None);
                }
                if size > 16 {
                    let mut escapes = 0;
                    let mut k = 0;
                    while k + 4 <= size {
                        if value[k] == b'\\'
                            && value[k + 1] == b'x'
                            && value[k + 2].is_ascii_digit()
                            && value[k + 3].is_ascii_digit()
                        {
                            escapes += 1;
                            k += 4;
                        } else {
                            k += 1;
                        }
                    }
                    if escapes > size / 10 {
                        args.log_info(format!("excluding long path containign hex: {}", shown));
                        return Ok(None);
                    }
                }
                // The path is parsed from the entire match, even if the indicator was cut at a
                // closing bracket; the reference runs on Windows, where this is a Windows path.
                let path = WinPath::parse(full);
                let parts = path.parts();
                let all_parts = parts.len() as i64;
                let date_likeness = ["yyyy", "yy", "mm", "dd", "hh", "ss"]
                    .iter()
                    .filter(|t| {
                        let upper = t.to_ascii_uppercase();
                        parts.iter().any(|p| p == t.as_bytes() || p == upper.as_bytes())
                    })
                    .count() as i64;
                if size < 20 && date_likeness >= all_parts - 1 {
                    args.log_info(format!("excluding path that looks like a date format: {}", shown));
                    return Ok(None);
                }
                let mut bad_parts = 0i64;
                if level >= 2 {
                    let limit = 0.5 + (level.min(4) as f64 * 0.1);
                    for (k, part) in parts.iter().enumerate() {
                        if k == 0 {
                            let colon = part.iter().position(|b| *b == b':');
                            if let Some(c) = colon {
                                if c == 1 && part.len() - c - 1 <= 1 {
                                    continue;
                                }
                            }
                            if part.first() == Some(&b'%') && part.last() == Some(&b'%') {
                                continue;
                            }
                            if part.len() == 1 {
                                continue;
                            }
                        }
                        if weight_path(part) < limit || weight_path(&part[..part.len().min(1)]) < 0.5 {
                            bad_parts += 1;
                            args.log_debug(format!("bad part {} in path: {}", k + 1, text(part)));
                        }
                    }
                }
                for filter_limit in [2u32, 3, 4] {
                    let bad_ratio = 1i64 << (filter_limit - 1);
                    if level >= filter_limit && bad_parts * bad_ratio >= all_parts {
                        args.log_info(format!("excluding path with bad parts: {}", shown));
                        return Ok(None);
                    }
                }
            }
            _ => {}
        }
        Ok(Some(value.to_vec()))
    }
}

impl Unit for Xtp {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        let mut masks: Vec<String> = Vec::new();
        for item in args.list("pattern") {
            match item {
                Arg::Str(mask) => masks.push(mask.clone()),
                Arg::Bytes(mask) => masks.push(text(mask)),
                other => return Err(Error::Value(format!("invalid pattern name: {:?}", other))),
            }
        }
        if masks.is_empty() {
            masks = DEFAULT_PATTERNS.iter().map(|m| m.to_string()).collect();
        }
        self.regex = Some(build_pattern(&masks)?);
        Ok(())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let options = Options::read(args)?;
        let Some(regex) = &self.regex else {
            return Err(Error::Critical("The unit was not set up.".into()));
        };
        let refined = Refined::new(regex);
        let matches = base::matches_filtered(&options, &data.data, regex)?;
        let searched: &[u8] = &matches.data;
        let plain = searched.as_ptr_range();
        let mut regions: Option<Utf16Regions> = None;
        let mut whitelist: HashSet<Vec<u8>> = HashSet::new();
        for (k, found) in matches.found.iter().enumerate() {
            let Some((name, value)) =
                refined.groupdict(found, searched).into_iter().find_map(|(name, value)| Some((name, value?)))
            else {
                return Err(Error::Critical("Received empty match.".into()));
            };
            if whitelist.contains(value) {
                continue;
            }
            // A match in UTF-16 encoded text is checked against the decoded text around it.
            let direct = plain.contains(&value.as_ptr());
            let (subject, pos) = if direct {
                (searched, found.start)
            } else {
                if regions.is_none() {
                    regions = Some(Utf16Regions::new(&options, searched)?);
                }
                match regions.as_ref().and_then(|r| r.locate(found, value)) {
                    Some(location) => location,
                    None => return Err(Error::Critical("The text around a match was not found.".into())),
                }
            };
            match self.check_match(args, subject, pos, name, value)? {
                Some(result) => {
                    let mut chunk = base::output(result, found, k);
                    chunk.set_var("pattern", Value::Str(name.to_string()));
                    out.emit_chunk(chunk);
                }
                None => {
                    whitelist.insert(value.to_vec());
                }
            }
        }
        Ok(())
    }
}
