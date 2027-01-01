//! Regular expression support for arguments.
//!
//! The handlers of regular expression arguments (`refinery.lib.argformats.DelayedRegexpArgument`)
//! and the `pos` handler of all arguments. Patterns are compiled by `crate::pyre`, named
//! patterns come from `crate::patterns`.

use std::collections::VecDeque;
use std::sync::OnceLock;

use crate::error::{Error, Result};
use crate::patterns;
use crate::pyre::{Flags, Regex};

/// Python's `re.escape` for byte strings.
pub use crate::pyre::escape;

/// Python's `\w` for text.
fn is_word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// The pattern of a named format or indicator for inclusion into another pattern: the names
/// of its groups, which are of the form `__name__`, get the number of the inclusion appended,
/// so that a pattern can be included more than once.
fn renamed(pattern: &str, tick: usize) -> String {
    static GROUP: OnceLock<Regex> = OnceLock::new();
    let group = GROUP.get_or_init(|| Regex::new(br"(?<=\(\?P[<=])__(\w+)__", Flags::NONE).expect("valid pattern"));
    let template = format!("__\\g<1>_{}__", tick);
    let renamed = group.sub(template.as_bytes(), pattern.as_bytes(), 0).expect("valid template");
    String::from_utf8(renamed).expect("patterns are ASCII")
}

/// The default handler of regular expression arguments: the pattern as latin-1, with the
/// refinery extensions `(??name)` and `(?/var=...)` expanded.
///
/// - `(??name)` is replaced by the pattern with that name from the formats or the indicators
///   of `crate::patterns`, as a group that does not capture. Unknown names are left alone.
/// - `(?/var=PATTERN)` is equivalent to `(?P<var>PATTERN)`.
pub fn extend_pattern(expression: &str) -> Result<Vec<u8>> {
    let expanded;
    let expression = if expression.contains("(?") {
        expanded = expand_named(&expand_assignments(expression));
        &expanded
    } else {
        expression
    };
    let mut out = Vec::with_capacity(expression.len());
    for c in expression.chars() {
        let code = c as u32;
        if code > 0xFF {
            return Err(Error::Value(format!(
                "'latin-1' codec can't encode character {} in the pattern: ordinal not in range(256)",
                crate::value::str_repr(&c.to_string())
            )));
        }
        out.push(code as u8);
    }
    Ok(out)
}

/// Replaces `(?/name=` by `(?P<name>`; the equivalent of substituting `\(\?/(\w+)=`.
fn expand_assignments(expression: &str) -> String {
    let mut out = String::with_capacity(expression.len());
    let mut rest = expression;
    while let Some(k) = rest.find("(?/") {
        let after = &rest[k + 3..];
        let end = after.find(|c| !is_word(c)).unwrap_or(after.len());
        if end > 0 && after[end..].starts_with('=') {
            out.push_str(&rest[..k]);
            out.push_str("(?P<");
            out.push_str(&after[..end]);
            out.push('>');
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[..k + 3]);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Replaces `(??name)` by the named pattern; the equivalent of substituting `\(\?\?([-\w]+)\)`.
fn expand_named(expression: &str) -> String {
    let mut out = String::with_capacity(expression.len());
    let mut rest = expression;
    let mut tick = 0;
    while let Some(k) = rest.find("(??") {
        let after = &rest[k + 3..];
        let end = after.find(|c| c != '-' && !is_word(c)).unwrap_or(after.len());
        if end == 0 || !after[end..].starts_with(')') {
            out.push_str(&rest[..k + 3]);
            rest = after;
            continue;
        }
        let name = &after[..end];
        out.push_str(&rest[..k]);
        match patterns::formats().get(name).or_else(|| patterns::indicators().get(name)) {
            Some(pattern) => {
                tick += 1;
                out.push_str("(?:");
                out.push_str(&renamed(pattern.str_pattern(), tick));
                out.push(')');
            }
            None => out.push_str(&rest[k..k + 3 + end + 1]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The handler `f:name`: the pattern of one of the formats that the unit `carve` supports.
pub fn named_pattern(name: &str) -> Result<Vec<u8>> {
    match patterns::formats().get(name) {
        Some(pattern) => Ok(pattern.bin_pattern().to_vec()),
        None => Err(Error::Argument(format!(
            "Based on the prefix \"f:\", the parser looked for a carve format named \"{}\". \
             No such format is known; prefix the entire expression with \"s:\" if this was \
             unintended, otherwise correct the format name spelling.",
            name
        ))),
    }
}

/// The handler `yara:pattern`: converts a hexadecimal expression with wildcards in the syntax
/// of YARA into a regular expression. `D?` becomes `[\xD0-\xDF]`, `?D` becomes a class of the
/// sixteen bytes that end in `D`, `??` becomes `.`, `~41` becomes `[^\x41]`, and a jump such
/// as `[2-6]` becomes `.{2,6}`. All other characters are left unchanged.
pub fn yara_to_regex(pattern: &[u8]) -> Result<Vec<u8>> {
    static JUMP: OnceLock<Regex> = OnceLock::new();
    static BYTE: OnceLock<Regex> = OnceLock::new();
    let jump = JUMP.get_or_init(|| Regex::new(br"(\[\s*\d*(?:\s*-\s*\d*)?\s*\])", Flags::NONE).expect("valid pattern"));
    let byte = BYTE.get_or_init(|| Regex::new(br"(~?)([A-Fa-f0-9?]{2})", Flags::NONE).expect("valid pattern"));

    let pieces: Vec<&[u8]> = jump.split(pattern, 0).into_iter().map(|piece| piece.unwrap_or(&[])).collect();
    let last_is_empty = pieces.last().is_none_or(|piece| piece.is_empty());
    let length = (pieces.len() / 2) as isize - last_is_empty as isize;

    let mut out = Vec::with_capacity(pattern.len() * 4);
    for (k, piece) in pieces.iter().enumerate() {
        if k % 2 == 0 {
            let converted = byte.sub_with(piece, 0, |m| {
                let mask = m.group(2).unwrap_or(&[]);
                let negated = m.group(1).is_some_and(|tilde| !tilde.is_empty());
                let mut class = Vec::new();
                if mask == b"??" {
                    if negated {
                        return Err(Error::argument("Found ~?? in YARA pattern; cannot negate arbitrary wildcard."));
                    }
                    return Ok(b".".to_vec());
                }
                if !mask.contains(&b'?') {
                    class.extend_from_slice(b"\\x");
                    class.extend_from_slice(mask);
                    if !negated {
                        return Ok(class);
                    }
                } else if mask[1] == b'?' {
                    class.extend_from_slice(b"\\x");
                    class.push(mask[0]);
                    class.extend_from_slice(b"0-\\x");
                    class.push(mask[0]);
                    class.push(b'F');
                } else {
                    for high in b"0123456789abcdef" {
                        class.extend_from_slice(b"\\x");
                        class.push(*high);
                        class.push(mask[1]);
                    }
                }
                let mut result = vec![b'['];
                if negated {
                    result.push(b'^');
                }
                result.extend_from_slice(&class);
                result.push(b']');
                Ok(result)
            })?;
            out.extend_from_slice(&converted);
        } else {
            let last = (k / 2) as isize == length;
            let inner = &piece[1..piece.len() - 1];
            let mut bounds: Vec<&[u8]> = inner.split(|b| *b == b'-').map(|bound| bound.trim_ascii()).collect();
            // Python also strips the vertical tab, which the pattern lets through as whitespace.
            for bound in bounds.iter_mut() {
                while let [0x0B, tail @ ..] | [tail @ .., 0x0B] = *bound {
                    *bound = tail.trim_ascii();
                }
            }
            if bounds.len() > 2 {
                return Err(Error::argument(format!("Invalid YARA range: {}", crate::value::bytes_repr(piece))));
            }
            if bounds.iter().all(|bound| bound.is_empty()) {
                out.extend_from_slice(if last { b".*" } else { b".*?" });
                continue;
            }
            if bounds[0].is_empty() {
                bounds[0] = b"0";
            }
            out.extend_from_slice(b".{");
            out.extend_from_slice(&bounds.join(&b","[..]));
            out.push(b'}');
        }
    }
    Ok(out)
}

/// The handler `pos[k]:regex`: the position of the k-th match of a regular expression in the
/// data, or -1 if there is none. For a negative k, the matches are counted from the last one,
/// and the result is the end of the match rather than its start.
pub fn position(regex: &[u8], data: &[u8], occurrence: i64) -> Result<i64> {
    let regex = Regex::new(regex, Flags::DOTALL)?;
    let mut matches = regex.find_iter(data, 0, usize::MAX);
    if occurrence < 0 {
        let count = occurrence.unsigned_abs() as usize;
        let mut window = VecDeque::new();
        for m in matches {
            window.push_back(m.end());
            if window.len() > count {
                window.pop_front();
            }
        }
        if window.len() < count {
            return Ok(-1);
        }
        Ok(window[0] as i64)
    } else {
        Ok(matches.nth(occurrence as usize).map_or(-1, |m| m.start() as i64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignments() {
        assert_eq!(extend_pattern("(?/x=ab+)c").unwrap(), b"(?P<x>ab+)c");
        assert_eq!(extend_pattern("(?/=a)(?/x y=a)").unwrap(), b"(?/=a)(?/x y=a)");
    }

    #[test]
    fn named() {
        assert_eq!(extend_pattern("(??nope)(??hex)").unwrap(), b"(??nope)(?:(?:[0-9a-fA-F]{2})+)");
        let twice = String::from_utf8(extend_pattern("(??hexarray)(??hexarray)").unwrap()).unwrap();
        assert!(twice.contains("(?P<__sep_1__>") && twice.contains("(?P=__sep_2__)"));
    }

    #[test]
    fn yara() {
        assert_eq!(yara_to_regex(b"41 ?? 4? [2-4] ~42").unwrap(), b"\\x41 . [\\x40-\\x4F] .{2,4} [^\\x42]".to_vec());
        assert_eq!(yara_to_regex(b"41[-]42[ ]").unwrap(), b"\\x41.*?\\x42.*".to_vec());
    }

    #[test]
    fn positions() {
        assert_eq!(position(b"b", b"abcabc", 0).unwrap(), 1);
        assert_eq!(position(b"b", b"abcabc", 1).unwrap(), 4);
        assert_eq!(position(b"b", b"abcabc", 2).unwrap(), -1);
        assert_eq!(position(b"b", b"abcabc", -1).unwrap(), 5);
        assert_eq!(position(b"b", b"abcabc", -2).unwrap(), 2);
        assert_eq!(position(b"b", b"abcabc", -3).unwrap(), -1);
    }
}
