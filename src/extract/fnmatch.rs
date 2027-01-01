//! Shell wildcard patterns: a port of `fnmatch.translate` of Python 3.13.

use crate::pyre;

enum Part {
    Star,
    Fixed(String),
}

/// A pattern for one arbitrary character. Patterns are matched against UTF-8, where a character
/// can have several bytes.
const ANY_CHARACTER: &str = r"(?:[\x00-\x7F]|[\xC0-\xFF][\x80-\xBF]*)";

fn escape(c: char) -> String {
    let mut buffer = [0u8; 4];
    let escaped = pyre::escape(c.encode_utf8(&mut buffer).as_bytes());
    String::from_utf8(escaped).unwrap_or_else(|_| c.to_string())
}

fn translate_parts(pattern: &str) -> Vec<Part> {
    let pat: Vec<char> = pattern.chars().collect();
    let n = pat.len();
    let mut res: Vec<Part> = Vec::new();
    let mut i = 0;
    let text = |range: std::ops::Range<usize>| -> String { pat[range].iter().collect() };
    while i < n {
        let c = pat[i];
        i += 1;
        match c {
            '*' => {
                if !matches!(res.last(), Some(Part::Star)) {
                    res.push(Part::Star);
                }
            }
            '?' => res.push(Part::Fixed(ANY_CHARACTER.to_string())),
            '[' => {
                let mut j = i;
                if j < n && pat[j] == '!' {
                    j += 1;
                }
                if j < n && pat[j] == ']' {
                    j += 1;
                }
                while j < n && pat[j] != ']' {
                    j += 1;
                }
                if j >= n {
                    res.push(Part::Fixed("\\[".to_string()));
                    continue;
                }
                let mut stuff = text(i..j);
                if !stuff.contains('-') {
                    stuff = stuff.replace('\\', "\\\\");
                } else {
                    let mut chunks: Vec<Vec<char>> = Vec::new();
                    let mut k = if pat[i] == '!' { i + 2 } else { i + 1 };
                    loop {
                        let found = (k..j).find(|p| pat[*p] == '-');
                        let Some(at) = found else { break };
                        chunks.push(pat[i..at].to_vec());
                        i = at + 1;
                        k = at + 3;
                        if k > j {
                            break;
                        }
                    }
                    let chunk = pat[i..j].to_vec();
                    if !chunk.is_empty() {
                        chunks.push(chunk);
                    } else if let Some(last) = chunks.last_mut() {
                        last.push('-');
                    }
                    // Remove empty ranges, which are invalid in a regular expression.
                    let mut k = chunks.len();
                    while k > 1 {
                        k -= 1;
                        let before = chunks[k - 1].last().copied();
                        let after = chunks[k].first().copied();
                        if let (Some(before), Some(after)) = (before, after) {
                            if before > after {
                                let tail: Vec<char> = chunks[k][1..].to_vec();
                                let head = &mut chunks[k - 1];
                                head.pop();
                                head.extend(tail);
                                chunks.remove(k);
                            }
                        }
                    }
                    stuff = chunks
                        .iter()
                        .map(|s| s.iter().collect::<String>().replace('\\', "\\\\").replace('-', "\\-"))
                        .collect::<Vec<_>>()
                        .join("-");
                }
                // Escape the set operations.
                let mut escaped = String::with_capacity(stuff.len());
                for c in stuff.chars() {
                    if matches!(c, '&' | '~' | '|') {
                        escaped.push('\\');
                    }
                    escaped.push(c);
                }
                let stuff = escaped;
                i = j + 1;
                if stuff.is_empty() {
                    res.push(Part::Fixed("(?!)".to_string()));
                } else if stuff == "!" {
                    res.push(Part::Fixed(ANY_CHARACTER.to_string()));
                } else if let Some(rest) = stuff.strip_prefix('!') {
                    res.push(Part::Fixed(format!("[^{}]", rest)));
                } else if stuff.starts_with('^') || stuff.starts_with('[') {
                    res.push(Part::Fixed(format!("[\\{}]", stuff)));
                } else {
                    res.push(Part::Fixed(format!("[{}]", stuff)));
                }
            }
            c => res.push(Part::Fixed(escape(c))),
        }
    }
    res
}

/// The regular expression that `fnmatch.translate` returns for the pattern, without the anchor
/// at its end. A question mark is translated to an expression for one UTF-8 character rather
/// than to a dot.
pub fn translate(pattern: &str) -> String {
    let inp = translate_parts(pattern);
    let n = inp.len();
    let mut res = String::new();
    let mut i = 0;
    while i < n {
        match &inp[i] {
            Part::Star => break,
            Part::Fixed(text) => res.push_str(text),
        }
        i += 1;
    }
    while i < n {
        i += 1;
        if i == n {
            res.push_str(".*");
            break;
        }
        let mut fixed = String::new();
        while i < n {
            match &inp[i] {
                Part::Star => break,
                Part::Fixed(text) => fixed.push_str(text),
            }
            i += 1;
        }
        if i == n {
            res.push_str(".*");
            res.push_str(&fixed);
        } else {
            res.push_str("(?>.*?");
            res.push_str(&fixed);
            res.push(')');
        }
    }
    format!("(?s:{})", res)
}
