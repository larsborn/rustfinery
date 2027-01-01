//! `JsonLexer`, `JsonBareObjectLexer` and `JsonLdLexer` of `pygments.lexers.data`.

use crate::units::sinks::pygments::engine::Tok;
use crate::units::sinks::pygments::token::{t, TokenType};
use crate::units::sinks::pygments::ure;

fn s(text: &[u32], a: usize, b: usize) -> String {
    ure::to_string(&text[a..b])
}

fn is_integer(c: u32) -> bool {
    c == 0x2D || (0x30..=0x39).contains(&c)
}

fn is_float(c: u32) -> bool {
    matches!(c, 0x2E | 0x65 | 0x45 | 0x2B)
}

fn is_constant(c: u32) -> bool {
    "truefalsenull".chars().any(|x| x as u32 == c)
}

fn is_hex(c: u32) -> bool {
    c < 128 && (c as u8).is_ascii_hexdigit()
}

fn is_punctuation(c: u32) -> bool {
    matches!(c, 0x7B | 0x7D | 0x5B | 0x5D | 0x2C)
}

fn is_whitespace(c: u32) -> bool {
    matches!(c, 0x20 | 0x0A | 0x0D | 0x09)
}

/// `JsonLexer.get_tokens_unprocessed`.
pub fn json(text: &[u32]) -> Vec<Tok> {
    let mut out: Vec<Tok> = Vec::new();
    let mut in_string = false;
    let mut in_escape = false;
    let mut in_unicode_escape = 0;
    let mut in_whitespace = false;
    let mut in_constant = false;
    let mut in_number = false;
    let mut in_float = false;
    let mut in_punctuation = false;
    let mut in_comment_single = false;
    let mut in_comment_multiline = false;
    let mut expecting_second_comment_opener = false;
    let mut expecting_second_comment_closer = false;
    let mut start = 0;
    let mut queue: Vec<Tok> = Vec::new();

    for (stop, &character) in text.iter().enumerate() {
        if in_string {
            if in_unicode_escape > 0 {
                if is_hex(character) {
                    in_unicode_escape -= 1;
                    if in_unicode_escape == 0 {
                        in_escape = false;
                    }
                } else {
                    in_unicode_escape = 0;
                    in_escape = false;
                }
            } else if in_escape {
                if character == 0x75 {
                    in_unicode_escape = 4;
                } else {
                    in_escape = false;
                }
            } else if character == 0x5C {
                in_escape = true;
            } else if character == 0x22 {
                queue.push((start, t::StringDouble(), s(text, start, stop + 1)));
                in_string = false;
                in_escape = false;
                in_unicode_escape = 0;
            }
            continue;
        } else if in_whitespace {
            if is_whitespace(character) {
                continue;
            }
            let tok = (start, t::Whitespace(), s(text, start, stop));
            if !queue.is_empty() {
                queue.push(tok);
            } else {
                out.push(tok);
            }
            in_whitespace = false;
        } else if in_constant {
            if is_constant(character) {
                continue;
            }
            out.push((start, t::KeywordConstant(), s(text, start, stop)));
            in_constant = false;
        } else if in_number {
            if is_integer(character) {
                continue;
            } else if is_float(character) {
                in_float = true;
                continue;
            }
            let tt = if in_float { t::NumberFloat() } else { t::NumberInteger() };
            out.push((start, tt, s(text, start, stop)));
            in_number = false;
            in_float = false;
        } else if in_punctuation {
            if is_punctuation(character) {
                continue;
            }
            out.push((start, t::Punctuation(), s(text, start, stop)));
            in_punctuation = false;
        } else if in_comment_single {
            if character != 0x0A {
                continue;
            }
            let tok = (start, t::CommentSingle(), s(text, start, stop));
            if !queue.is_empty() {
                queue.push(tok);
            } else {
                out.push(tok);
            }
            in_comment_single = false;
        } else if in_comment_multiline {
            if character == 0x2A {
                expecting_second_comment_closer = true;
            } else if expecting_second_comment_closer {
                expecting_second_comment_closer = false;
                if character == 0x2F {
                    let tok = (start, t::CommentMultiline(), s(text, start, stop + 1));
                    if !queue.is_empty() {
                        queue.push(tok);
                    } else {
                        out.push(tok);
                    }
                    in_comment_multiline = false;
                }
            }
            continue;
        } else if expecting_second_comment_opener {
            expecting_second_comment_opener = false;
            if character == 0x2F {
                in_comment_single = true;
                continue;
            } else if character == 0x2A {
                in_comment_multiline = true;
                continue;
            }
            out.append(&mut queue);
            out.push((start, t::Error(), s(text, start, stop)));
        }

        start = stop;
        if character == 0x22 {
            in_string = true;
        } else if is_whitespace(character) {
            in_whitespace = true;
        } else if matches!(character, 0x66 | 0x6E | 0x74) {
            out.append(&mut queue);
            in_constant = true;
        } else if is_integer(character) {
            out.append(&mut queue);
            in_number = true;
        } else if character == 0x3A {
            for (qs, qt, qv) in queue.drain(..) {
                if qt == t::StringDouble() {
                    out.push((qs, t::NameTag(), qv));
                } else {
                    out.push((qs, qt, qv));
                }
            }
            in_punctuation = true;
        } else if is_punctuation(character) {
            out.append(&mut queue);
            in_punctuation = true;
        } else if character == 0x2F {
            expecting_second_comment_opener = true;
        } else {
            out.append(&mut queue);
            out.push((start, t::Error(), ure::to_string(&[character])));
        }
    }
    out.append(&mut queue);
    let rest = || s(text, start.min(text.len()), text.len());
    let tail: Option<TokenType> = if in_string {
        Some(t::Error())
    } else if in_float {
        Some(t::NumberFloat())
    } else if in_number {
        Some(t::NumberInteger())
    } else if in_constant {
        Some(t::KeywordConstant())
    } else if in_whitespace {
        Some(t::Whitespace())
    } else if in_punctuation {
        Some(t::Punctuation())
    } else if in_comment_single {
        Some(t::CommentSingle())
    } else if in_comment_multiline || expecting_second_comment_opener {
        Some(t::Error())
    } else {
        None
    };
    if let Some(tt) = tail {
        out.push((start, tt, rest()));
    }
    out
}

const JSON_LD_KEYWORDS: &[&str] = &[
    "base", "container", "context", "direction", "graph", "id", "import", "included", "index",
    "json", "language", "list", "nest", "none", "prefix", "propagate", "protected", "reverse",
    "set", "type", "value", "version", "vocab",
];

/// `JsonLdLexer.get_tokens_unprocessed`.
pub fn json_ld(text: &[u32]) -> Vec<Tok> {
    json(text)
        .into_iter()
        .map(|(i, tt, v)| {
            let keyword = v
                .strip_prefix("\"@")
                .and_then(|r| r.strip_suffix('"'))
                .is_some_and(|k| JSON_LD_KEYWORDS.contains(&k));
            if tt == t::NameTag() && keyword {
                (i, t::NameDecorator(), v)
            } else {
                (i, tt, v)
            }
        })
        .collect()
}
