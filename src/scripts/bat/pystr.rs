//! Helpers that give Rust strings the behaviour of Python `str` methods and of `ntpath`, as far
//! as the batch library depends on it. Offsets and lengths count code points, as in Python.

use num_bigint::BigInt;

use super::unidata;

/// `str.isspace` for one character.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `str.isspace`: false for the empty string.
pub fn isspace(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_space)
}

/// `\w` of a Python `str` pattern.
pub fn is_word(c: char) -> bool {
    c == '_' || unidata::is_alnum(c)
}

pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

pub fn lstrip(s: &str) -> &str {
    s.trim_start_matches(is_space)
}

pub fn rstrip(s: &str) -> &str {
    s.trim_end_matches(is_space)
}

/// `str.split()` without arguments.
pub fn split(s: &str) -> Vec<&str> {
    s.split(is_space).filter(|p| !p.is_empty()).collect()
}

/// `str.split(None, maxsplit)`.
pub fn split_max(s: &str, maxsplit: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = lstrip(s);
    while !rest.is_empty() {
        if out.len() == maxsplit {
            out.push(rstrip(rest));
            break;
        }
        match rest.find(is_space) {
            Some(k) => {
                out.push(&rest[..k]);
                rest = lstrip(&rest[k..]);
            }
            None => {
                out.push(rest);
                break;
            }
        }
    }
    out
}

/// `str.upper`.
pub fn upper(s: &str) -> String {
    s.to_uppercase()
}

/// `str.lower`.
pub fn lower(s: &str) -> String {
    s.to_lowercase()
}

/// `str.casefold`: the lower case form of the upper case form of each character, except for
/// the characters that are listed with their folded form.
pub fn casefold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if let Some(folded) = unidata::casefold(c) {
            out.push_str(folded);
            continue;
        }
        for u in c.to_uppercase() {
            out.extend(u.to_lowercase());
        }
    }
    out
}

fn is_line_break(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// `str.splitlines(keepends)`.
pub fn splitlines(s: &str, keepends: bool) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((k, c)) = it.next() {
        if !is_line_break(c) {
            continue;
        }
        let mut end = k + c.len_utf8();
        if c == '\r' {
            if let Some(&(_, '\n')) = it.peek() {
                it.next();
                end += 1;
            }
        }
        out.push(if keepends { &s[start..end] } else { &s[start..k] });
        start = end;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// `len(s)`.
pub fn len(s: &str) -> usize {
    s.chars().count()
}

/// `s[start:]` for a non-negative start.
pub fn from(s: &str, start: usize) -> &str {
    match s.char_indices().nth(start) {
        Some((k, _)) => &s[k..],
        None => "",
    }
}

/// `s[:end]` for a non-negative end.
pub fn upto(s: &str, end: usize) -> &str {
    match s.char_indices().nth(end) {
        Some((k, _)) => &s[..k],
        None => s,
    }
}

/// `s[start:end]` for non-negative bounds.
pub fn slice(s: &str, start: usize, end: usize) -> &str {
    if end <= start {
        return "";
    }
    from(upto(s, end), start)
}

/// `s[k:k+1]`.
pub fn at(s: &str, k: usize) -> Option<char> {
    s.chars().nth(k)
}

/// `str.partition`.
pub fn partition<'a>(s: &'a str, sep: &str) -> (&'a str, bool, &'a str) {
    match s.find(sep) {
        Some(k) => (&s[..k], true, &s[k + sep.len()..]),
        None => (s, false, ""),
    }
}

/// `str.rpartition`.
pub fn rpartition<'a>(s: &'a str, sep: &str) -> (&'a str, bool, &'a str) {
    match s.rfind(sep) {
        Some(k) => (&s[..k], true, &s[k + sep.len()..]),
        None => ("", false, s),
    }
}

/// `str.isprintable` for one character.
pub fn is_printable(c: char) -> bool {
    unidata::is_printable(c)
}

/// `str.isalpha` for one character.
pub fn is_alpha(c: char) -> bool {
    unidata::is_alpha(c)
}

/// `repr(s)`.
pub fn repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_printable(c) => out.push(c),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push(quote);
    out
}

/// `int(text, base)` for the bases 8, 10 and 16.
pub fn int(text: &str, base: u32) -> Option<BigInt> {
    let t = strip(text);
    let (negative, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let mut digits = t;
    if base == 16 && (t.starts_with("0x") || t.starts_with("0X")) {
        digits = &t[2..];
        digits = digits.strip_prefix('_').unwrap_or(digits);
    } else if base == 8 && (t.starts_with("0o") || t.starts_with("0O")) {
        digits = &t[2..];
        digits = digits.strip_prefix('_').unwrap_or(digits);
    }
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    let mut value = BigInt::from(0);
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let d = match super::unidata::digit(c) {
            Some(d) if d < base => d,
            Some(_) => return None,
            None => c.to_digit(base)?,
        };
        value = value * base + d;
    }
    Some(if negative { -value } else { value })
}

/// The functions of `ntpath` that the batch library uses, as Python 3.13 implements them.
pub mod ntpath {
    fn is_sep(c: char) -> bool {
        c == '\\' || c == '/'
    }

    /// `ntpath.normcase`: lower case and backslashes. Windows maps each character on its own.
    pub fn normcase(s: &str) -> String {
        s.chars()
            .map(|c| {
                if c == '/' {
                    return '\\';
                }
                super::super::unidata::normcase(c)
            })
            .collect()
    }

    pub fn isabs(s: &str) -> bool {
        let head: Vec<char> = s.chars().take(3).map(|c| if c == '/' { '\\' } else { c }).collect();
        (head.len() >= 3 && head[1] == ':' && head[2] == '\\') || (head.len() >= 2 && head[0] == '\\' && head[1] == '\\')
    }

    /// `ntpath.splitroot`: drive, root and tail.
    pub fn splitroot(p: &str) -> (&str, &str, &str) {
        let normp: Vec<char> = p.chars().map(|c| if c == '/' { '\\' } else { c }).collect();
        let byte = |k: usize| p.char_indices().nth(k).map(|(b, _)| b).unwrap_or(p.len());
        if normp.first() == Some(&'\\') {
            if normp.get(1) == Some(&'\\') {
                let head: String = normp.iter().take(8).collect::<String>().to_uppercase();
                let start = if head == "\\\\?\\UNC\\" { 8 } else { 2 };
                let find = |from: usize| (from..normp.len()).find(|&k| normp[k] == '\\');
                let Some(index) = find(start.min(normp.len())) else { return (p, "", "") };
                let Some(index2) = find(index + 1) else { return (p, "", "") };
                return (&p[..byte(index2)], &p[byte(index2)..byte(index2 + 1)], &p[byte(index2 + 1)..]);
            }
            return ("", &p[..1], &p[1..]);
        }
        if normp.get(1) == Some(&':') {
            if normp.get(2) == Some(&'\\') {
                return (&p[..byte(2)], &p[byte(2)..byte(3)], &p[byte(3)..]);
            }
            return (&p[..byte(2)], "", &p[byte(2)..]);
        }
        ("", "", p)
    }

    pub fn splitdrive(p: &str) -> (&str, &str) {
        let (drive, _, _) = splitroot(p);
        (drive, &p[drive.len()..])
    }

    pub fn join(path: &str, paths: &[&str]) -> String {
        let (d, r, t) = splitroot(path);
        let (mut drive, mut root, mut tail) = (d.to_string(), r.to_string(), t.to_string());
        for p in paths {
            let (p_drive, p_root, p_path) = splitroot(p);
            if !p_root.is_empty() {
                if !p_drive.is_empty() || drive.is_empty() {
                    drive = p_drive.to_string();
                }
                root = p_root.to_string();
                tail = p_path.to_string();
                continue;
            } else if !p_drive.is_empty() && p_drive != drive {
                if p_drive.to_lowercase() != drive.to_lowercase() {
                    drive = p_drive.to_string();
                    root = p_root.to_string();
                    tail = p_path.to_string();
                    continue;
                }
                drive = p_drive.to_string();
            }
            if !tail.is_empty() && !tail.ends_with(is_sep) {
                tail.push('\\');
            }
            tail.push_str(p_path);
        }
        if !tail.is_empty() && root.is_empty() && !drive.is_empty() && !drive.ends_with([':', '\\', '/']) {
            return format!("{}\\{}", drive, tail);
        }
        format!("{}{}{}", drive, root, tail)
    }

    pub fn split(p: &str) -> (String, &str) {
        let (d, r, t) = splitroot(p);
        let cut = t.rfind(is_sep).map(|k| k + 1).unwrap_or(0);
        let (head, tail) = (&t[..cut], &t[cut..]);
        (format!("{}{}{}", d, r, head.trim_end_matches(is_sep)), tail)
    }

    pub fn basename(p: &str) -> &str {
        split(p).1
    }

    pub fn dirname(p: &str) -> String {
        split(p).0
    }

    pub fn splitext(p: &str) -> (&str, &str) {
        let sep = p.rfind(is_sep).map(|k| k as isize).unwrap_or(-1);
        if let Some(dot) = p.rfind('.') {
            if dot as isize > sep {
                let name = &p[(sep + 1) as usize..dot];
                if name.chars().any(|c| c != '.') {
                    return (&p[..dot], &p[dot..]);
                }
            }
        }
        (p, "")
    }

    pub fn normpath(path: &str) -> String {
        let path = path.replace('/', "\\");
        let (drive, root, tail) = splitroot(&path);
        let prefix = format!("{}{}", drive, root);
        let mut comps: Vec<&str> = tail.split('\\').collect();
        let mut i = 0;
        while i < comps.len() {
            if comps[i].is_empty() || comps[i] == "." {
                comps.remove(i);
            } else if comps[i] == ".." {
                if i > 0 && comps[i - 1] != ".." {
                    comps.drain(i - 1..=i);
                    i -= 1;
                } else if i == 0 && !root.is_empty() {
                    comps.remove(i);
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        if prefix.is_empty() && comps.is_empty() {
            return ".".to_string();
        }
        format!("{}{}", prefix, comps.join("\\"))
    }

    /// `ntpath.abspath` without asking the operating system. The reference calls the Windows
    /// function `GetFullPathNameW` here, even for the paths of emulated files; this mimics what
    /// Windows 11 does to a path: a path with a drive but no root starts at the root of that
    /// drive, a single period at the end of a folder name is removed, all periods and spaces
    /// at the end of the path are removed, and a file named `nul` is the device of that name.
    pub fn abspath(path: &str) -> String {
        let normal = normpath(path);
        let (drive, root, tail) = splitroot(&normal);
        // a path without a root is relative to the current folder of its drive, which is the
        // root here; Windows then reports the drive letter in upper case
        let rootless = root.is_empty() && !drive.is_empty();
        let upper = drive.to_ascii_uppercase();
        let (drive, root) = if rootless { (upper.as_str(), "\\") } else { (drive, root) };
        let mut segments: Vec<&str> = tail.split('\\').collect();
        let last = segments.pop().unwrap_or("");
        for segment in segments.iter_mut() {
            if segment.ends_with('.') && !segment.ends_with("..") {
                *segment = &segment[..segment.len() - 1];
            }
        }
        let last = last.trim_end_matches(['.', ' ']);
        if last.eq_ignore_ascii_case("nul") || last.to_ascii_lowercase().starts_with("nul:") {
            return format!("\\\\.\\{}", &last[..3]);
        }
        segments.push(last);
        format!("{}{}{}", drive, root, segments.join("\\"))
    }

    /// `ntpath.relpath`; see `abspath`.
    pub fn relpath(path: &str, start: &str) -> Result<String, String> {
        if path.is_empty() {
            return Err("no path specified".into());
        }
        let start_abs = abspath(start);
        let path_abs = abspath(path);
        let (start_drive, _, start_rest) = splitroot(&start_abs);
        let (path_drive, _, path_rest) = splitroot(&path_abs);
        if normcase(start_drive) != normcase(path_drive) {
            return Err(format!(
                "path is on mount {}, start on mount {}",
                super::repr(path_drive),
                super::repr(start_drive)
            ));
        }
        let start_list: Vec<&str> = if start_rest.is_empty() { Vec::new() } else { start_rest.split('\\').collect() };
        let path_list: Vec<&str> = if path_rest.is_empty() { Vec::new() } else { path_rest.split('\\').collect() };
        let mut i = 0;
        for (a, b) in start_list.iter().zip(&path_list) {
            if normcase(a) != normcase(b) {
                break;
            }
            i += 1;
        }
        let mut rel: Vec<&str> = vec![".."; start_list.len() - i];
        rel.extend(&path_list[i..]);
        if rel.is_empty() {
            return Ok(".".into());
        }
        Ok(rel.join("\\"))
    }
}
