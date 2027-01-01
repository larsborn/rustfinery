//! Units that show a JSON dictionary as JSON or as a table: a port of `JSONTableUnit`.
//!
//! Such a unit computes a [`Json`] value for its input and passes it to [`emit`], which reads
//! the arguments `-t` and `-m`.

use crate::args::Args;
use crate::json::{self, Json};
use crate::unit::Out;

/// The width that `get_terminal_size` reports when no terminal is attached. The variable
/// `REFINERY_TERM_SIZE` overrides it; the size of an attached terminal is not queried here.
pub fn terminal_size() -> usize {
    match std::env::var("REFINERY_TERM_SIZE").ok().and_then(|v| v.trim().parse::<usize>().ok()) {
        Some(size) if size > 0 => size,
        _ => 99,
    }
}

/// `str.isprintable` for one character, for the characters that matter in a table.
fn printable(c: char) -> bool {
    !(c.is_control() || matches!(c, '\u{AD}' | '\u{2028}' | '\u{2029}') || (c.is_whitespace() && c != ' '))
}

const TW_WHITESPACE: [char; 6] = ['\t', '\n', '\x0b', '\x0c', '\r', ' '];

fn tw_ws(c: char) -> bool {
    TW_WHITESPACE.contains(&c)
}

/// `\w` of Python's `re` for `str` patterns.
fn tw_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `[^\d\W]`: a word character that is not a digit.
fn tw_letter(c: char) -> bool {
    tw_word(c) && !c.is_numeric()
}

/// `[\w!"'&.,?]`
fn tw_punct(c: char) -> bool {
    tw_word(c) || matches!(c, '!' | '"' | '\'' | '&' | '.' | ',' | '?')
}

/// Whether `-{2,}\w` matches at position `k`.
fn tw_emdash_at(t: &[char], k: usize) -> bool {
    let mut e = k;
    while e < t.len() && t[e] == '-' {
        e += 1;
    }
    e - k >= 2 && e < t.len() && tw_word(t[e])
}

/// The chunks of `TextWrapper._split`, a port of `wordsep_re` of CPython 3.13.
fn tw_split(t: &[char]) -> Vec<Vec<char>> {
    let mut chunks = Vec::new();
    let mut i = 0;
    let n = t.len();
    while i < n {
        let end = if tw_ws(t[i]) {
            let mut e = i;
            while e < n && tw_ws(t[e]) {
                e += 1;
            }
            e
        } else if i > 0 && tw_punct(t[i - 1]) && tw_emdash_at(t, i) {
            let mut e = i;
            while e < n && t[e] == '-' {
                e += 1;
            }
            e
        } else {
            let mut found = None;
            let mut j = i + 1;
            while j <= n && !tw_ws(t[j - 1]) {
                // hyphenated word: the hyphen at j is consumed
                if j < n && t[j] == '-' {
                    let behind = (j >= 2 && tw_letter(t[j - 2]) && tw_letter(t[j - 1]))
                        || (j >= 3 && tw_letter(t[j - 3]) && t[j - 2] == '-' && tw_letter(t[j - 1]));
                    let ahead = j + 1 < n
                        && tw_letter(t[j + 1])
                        && ((j + 2 < n && tw_letter(t[j + 2]))
                            || (j + 3 < n && t[j + 2] == '-' && tw_letter(t[j + 3])));
                    if behind && ahead {
                        found = Some(j + 1);
                        break;
                    }
                }
                if j == n || tw_ws(t[j]) {
                    found = Some(j);
                    break;
                }
                if tw_punct(t[j - 1]) && tw_emdash_at(t, j) {
                    found = Some(j);
                    break;
                }
                j += 1;
            }
            found.unwrap_or(n)
        };
        chunks.push(t[i..end].to_vec());
        i = end;
    }
    chunks
}

/// `textwrap.wrap(text, width)` with the default options of CPython 3.13: tabs are expanded,
/// whitespace characters become spaces, words are split after hyphens, long words are broken.
/// A width below 1 is an error in Python; here it is treated as 1.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    // str.expandtabs(8), then replace_whitespace
    let mut munged: Vec<char> = Vec::with_capacity(text.len());
    let mut column = 0usize;
    for c in text.chars() {
        match c {
            '\t' => {
                let pad = 8 - column % 8;
                munged.extend(std::iter::repeat(' ').take(pad));
                column += pad;
            }
            '\n' | '\r' => {
                munged.push(' ');
                column = 0;
            }
            c if tw_ws(c) => {
                munged.push(' ');
                column += 1;
            }
            c => {
                munged.push(c);
                column += 1;
            }
        }
    }
    let mut chunks = tw_split(&munged);
    chunks.reverse();
    let blank = |chunk: &[char]| chunk.iter().all(|c| c.is_whitespace());
    let mut lines: Vec<String> = Vec::new();
    while !chunks.is_empty() {
        let mut line: Vec<Vec<char>> = Vec::new();
        let mut length = 0usize;
        if !lines.is_empty() && blank(chunks.last().unwrap()) {
            chunks.pop();
        }
        while let Some(chunk) = chunks.last() {
            if length + chunk.len() <= width {
                length += chunk.len();
                line.push(chunks.pop().unwrap());
            } else {
                break;
            }
        }
        if let Some(chunk) = chunks.last_mut() {
            if chunk.len() > width {
                // _handle_long_word
                let space_left = width - length;
                let mut end = space_left;
                if chunk.len() > space_left {
                    if let Some(h) = chunk[..space_left].iter().rposition(|c| *c == '-') {
                        if h > 0 && chunk[..h].iter().any(|c| *c != '-') {
                            end = h + 1;
                        }
                    }
                }
                let rest = chunk.split_off(end);
                line.push(std::mem::replace(chunk, rest));
            }
        }
        if line.last().map_or(false, |chunk| blank(chunk)) {
            line.pop();
        }
        if !line.is_empty() {
            lines.push(line.concat().into_iter().collect());
        }
    }
    lines
}

/// Emits the value as JSON, or with `-t` as one chunk per line of a flattened table. Nothing
/// is emitted for a value that Python considers false.
pub fn emit(args: &Args, parsed: Option<&Json>, out: &mut Out) {
    let _ = try_emit(args, parsed, out, false);
}

/// `emit`, but a table without rows fails like the reference (`max()` of an empty sequence)
/// when `strict` is set.
pub fn try_emit(args: &Args, parsed: Option<&Json>, out: &mut Out, strict: bool) -> crate::error::Result<()> {
    let Some(parsed) = parsed.filter(|value| value.truthy()) else {
        return Ok(());
    };
    if !args.flag("tabular") {
        out.emit(json::dumps(parsed, !args.flag("minimal")));
        return Ok(());
    }
    let table = json::flattened(parsed, "", ".");
    if strict && table.is_empty() {
        return Err(crate::error::Error::Value("max() iterable argument is empty".into()));
    }
    let width = table.iter().map(|(key, _)| key.chars().count()).max().unwrap_or(0);
    let tsize = terminal_size().saturating_sub(width + 4);
    for (key, value) in table {
        let text = match value {
            Json::Str(s) => {
                let s = s.trim();
                if !s.chars().all(printable) && s.chars().all(|c| (c as u32) < 0x100) {
                    s.chars().map(|c| format!("{:02x}", c as u32)).collect::<Vec<_>>().join(":")
                } else {
                    s.to_string()
                }
            }
            other => other.py_str().trim_end().to_string(),
        };
        let mut lines = wrap(&text, tsize).into_iter();
        let Some(first) = lines.next() else { continue };
        out.emit(format!("{:<width$} : {}", key, first, width = width).into_bytes());
        for line in lines {
            out.emit(format!("{:<width$}{}", "", line, width = width + 3).into_bytes());
        }
    }
    Ok(())
}
