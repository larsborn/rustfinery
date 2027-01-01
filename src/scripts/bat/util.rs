//! A port of `refinery.lib.scripts.bat.util`.

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use super::pystr::{self, is_space};

/// The range of a `FOR /L` loop: start, step and inclusive stop.
#[derive(Clone, Debug, PartialEq)]
pub struct BatchRange {
    pub start: BigInt,
    pub step: BigInt,
    pub stop: BigInt,
}

impl BatchRange {
    pub fn new(start: BigInt, step: BigInt, stop: BigInt) -> BatchRange {
        BatchRange { start, step, stop }
    }

    pub fn infinite(&self) -> bool {
        self.step.is_zero() && self.start <= self.stop
    }

    pub fn iter(&self) -> BatchRangeIter {
        BatchRangeIter { index: self.start.clone(), step: self.step.clone(), stop: self.stop.clone() }
    }
}

pub struct BatchRangeIter {
    index: BigInt,
    step: BigInt,
    stop: BigInt,
}

impl Iterator for BatchRangeIter {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let more = if self.step.is_negative() { self.index >= self.stop } else { self.index <= self.stop };
        if !more {
            return None;
        }
        let item = self.index.to_string();
        self.index += &self.step;
        Some(item)
    }
}

/// `batchint` without a default: `None` stands for the `ValueError` of the reference.
pub fn batchint(expr: &str) -> Option<BigInt> {
    let m = usize::from(expr.starts_with('-'));
    let head = pystr::slice(expr, m, m + 2);
    let base = if head == "0x" || head == "0X" {
        16
    } else if pystr::at(expr, m) == Some('0') {
        8
    } else {
        10
    };
    pystr::int(expr, base)
}

/// `batchint(expr, default)`.
pub fn batchint_or(expr: &str, default: i64) -> BigInt {
    batchint(expr).unwrap_or_else(|| BigInt::from(default))
}

/// Clamps an integer of any size to what can index a string.
pub fn clamp(value: &BigInt) -> i64 {
    value.to_i64().unwrap_or(if value.is_negative() { i64::MIN } else { i64::MAX })
}

/// `re.sub('"(.*?)("|$)', '\\1', token)`.
pub fn unquote(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    let size = chars.len();
    let mut out = String::with_capacity(token.len());
    let mut i = 0;
    while i < size {
        if chars[i] != '"' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let mut matched = None;
        loop {
            if j >= size {
                matched = Some((j, j));
                break;
            }
            match chars[j] {
                '"' => {
                    matched = Some((j, j + 1));
                    break;
                }
                '\n' => {
                    if j == size - 1 {
                        matched = Some((j, j));
                    }
                    break;
                }
                _ => j += 1,
            }
        }
        match matched {
            Some((end, resume)) => {
                out.extend(&chars[i + 1..end]);
                i = resume;
            }
            None => {
                out.push('"');
                i += 1;
            }
        }
    }
    out
}

/// Splits a command line at whitespace that is neither inside quotes nor preceded by a caret.
/// Whitespace runs are returned as pieces of their own.
pub fn split_arguments(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let size = chars.len();
    let mut pieces = Vec::new();
    let mut piece = String::new();
    let mut quoted = false;
    let mut k = 0;
    while k < size {
        let c = chars[k];
        if c == '"' {
            quoted = !quoted;
            piece.push(c);
            k += 1;
            continue;
        }
        if c == '^' && k + 1 < size {
            piece.push(c);
            piece.push(chars[k + 1]);
            k += 2;
            continue;
        }
        if is_space(c) && !quoted {
            if !piece.is_empty() {
                pieces.push(std::mem::take(&mut piece));
            }
            let mut j = k;
            while j < size && is_space(chars[j]) {
                j += 1;
            }
            pieces.push(chars[k..j].iter().collect());
            k = j;
            continue;
        }
        piece.push(c);
        k += 1;
    }
    if !piece.is_empty() {
        pieces.push(piece);
    }
    pieces
}

pub fn enquote(token: &str) -> String {
    let mut token = token.to_string();
    if token.chars().any(|c| matches!(c, ' ' | '\t' | '\x0b' | '&' | '<' | '>' | '^' | '|')) {
        token = format!("\"{}\"", token.replace('"', "\"\"\""));
    }
    token.replace('%', "%%")
}

/// The command that `cmd /c` or `cmd /k` runs, given the text after the switch.
pub fn cmd_unquote(command: &str, strip: bool, names_executable: &dyn Fn(&str) -> bool) -> String {
    let body = pystr::lstrip(command);
    if !body.starts_with('"') {
        return command.to_string();
    }
    let rest = &body[1..];
    let Some(last) = rest.rfind('"') else { return command.to_string() };
    let (inner, after) = (&rest[..last], &rest[last + 1..]);
    if !strip
        && command.matches('"').count() == 2
        && pystr::strip(after).is_empty()
        && inner.chars().any(is_space)
        && !inner.chars().any(|c| "&<>()@^|".contains(c))
        && names_executable(inner)
    {
        return command.to_string();
    }
    format!("{}{}", inner, after)
}

/// The arguments of a START command. The member `program` is the index of the piece that names
/// the started program; all pieces after it are passed to that program.
pub struct StartArguments {
    pub title: String,
    pub directory: Option<String>,
    pub inherit_environment: bool,
    pub program: usize,
}

pub fn parse_start_arguments<S: AsRef<str>>(pieces: &[S]) -> Option<StartArguments> {
    let mut title: Option<String> = None;
    let mut directory = None;
    let mut inherit = true;
    let mut pending: Option<String> = None;
    for (k, piece) in pieces.iter().enumerate() {
        let piece = piece.as_ref();
        if pystr::isspace(piece) {
            continue;
        }
        if let Some(flag) = pending.take() {
            if flag == "/D" {
                directory = Some(unquote(piece));
            }
            continue;
        }
        if title.is_none() {
            if piece.contains('"') {
                title = Some(unquote(piece));
                continue;
            }
            title = Some(String::new());
        }
        if !piece.starts_with('/') {
            return Some(StartArguments {
                title: title.unwrap_or_default(),
                directory,
                inherit_environment: inherit,
                program: k,
            });
        }
        let flag = pystr::upper(piece);
        if matches!(flag.as_str(), "/D" | "/NODE" | "/AFFINITY" | "/MACHINE") {
            pending = Some(flag);
        } else if flag.starts_with("/D") {
            directory = Some(unquote(pystr::from(piece, 2)));
        } else if flag == "/I" {
            inherit = false;
        }
    }
    None
}

/// `uncaret(token, True)`: removes one level of caret escapes without regard to quotes.
pub fn uncaret_plain(token: &str) -> (bool, String) {
    let chars: Vec<char> = token.chars().collect();
    let size = chars.len();
    let mut out = String::with_capacity(token.len());
    let mut trailing = false;
    let mut i = 0;
    while i < size {
        if chars[i] != '^' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        if i + 1 < size && chars[i + 1] != '\n' {
            out.push(chars[i + 1]);
            i += 2;
        } else if i + 1 == size || (i + 2 == size && chars[i + 1] == '\n') {
            trailing = true;
            out.push('^');
            i += 1;
        } else {
            out.push('^');
            i += 1;
        }
    }
    (trailing, out)
}

/// `uncaret(token)`: removes one level of caret escapes outside of quotes.
pub fn uncaret(token: &str, ignore_quotes: bool) -> (bool, String) {
    if ignore_quotes {
        return uncaret_plain(token);
    }
    // re.split('(".*?")', token): the parts with an even index are outside of quotes.
    let chars: Vec<char> = token.chars().collect();
    let size = chars.len();
    let mut out = String::with_capacity(token.len());
    let mut outside = String::new();
    let mut i = 0;
    while i < size {
        if chars[i] == '"' {
            let mut j = i + 1;
            while j < size && chars[j] != '"' && chars[j] != '\n' {
                j += 1;
            }
            if j < size && chars[j] == '"' {
                let (_, part) = uncaret_plain(&outside);
                out.push_str(&part);
                outside.clear();
                out.extend(&chars[i..=j]);
                i = j + 1;
                continue;
            }
        }
        outside.push(chars[i]);
        i += 1;
    }
    // the last part decides whether the token ends in a caret
    let (trailing, part) = uncaret_plain(&outside);
    out.push_str(&part);
    (trailing, out)
}

fn findstr_class_end(pattern: &[char], start: usize) -> Option<usize> {
    let mut j = start + 1;
    if j < pattern.len() && pattern[j] == '^' {
        j += 1;
    }
    if j < pattern.len() && pattern[j] == ']' {
        j += 1;
    }
    while j < pattern.len() {
        if pattern[j] == ']' {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn findstr_class(text: &[char]) -> String {
    let mut inner: String = text[1..text.len() - 1].iter().collect();
    let mut negate = "";
    if inner.starts_with('^') {
        negate = "^";
        inner = inner[1..].to_string();
    }
    let inner = inner.replace('\\', "\\\\").replace(']', "\\]");
    format!("[{}{}]", negate, inner)
}

/// `re.escape` for text.
pub fn re_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Translates a single findstr search expression into an equivalent Python regular expression.
pub fn findstr_to_regex(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let size = chars.len();
    let mut out = String::new();
    let mut i = 0;
    let mut prev_atom = false;
    while i < size {
        let c = chars[i];
        if c == '\\' {
            match chars.get(i + 1) {
                Some('<') | Some('>') => {
                    out.push_str("\\b");
                    prev_atom = false;
                }
                None => {
                    out.push_str("\\\\");
                    prev_atom = true;
                }
                Some(&n) if ".*[]^$\\".contains(n) => {
                    out.push_str(&re_escape(&n.to_string()));
                    prev_atom = true;
                }
                Some(&n) => {
                    out.push_str(&re_escape(&format!("\\{}", n)));
                    prev_atom = true;
                }
            }
            i += 2;
            continue;
        }
        if c == '[' {
            if let Some(end) = findstr_class_end(&chars, i) {
                out.push_str(&findstr_class(&chars[i..=end]));
                prev_atom = true;
                i = end + 1;
                continue;
            }
        }
        if c == '.' {
            out.push('.');
            prev_atom = true;
        } else if c == '*' && prev_atom {
            out.push('*');
            prev_atom = false;
        } else if c == '^' && i == 0 {
            out.push('^');
            prev_atom = false;
        } else if c == '$' && i == size - 1 {
            out.push('$');
            prev_atom = false;
        } else {
            out.push_str(&re_escape(&c.to_string()));
            prev_atom = true;
        }
        i += 1;
    }
    out
}
