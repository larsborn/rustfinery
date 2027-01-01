//! The unit `termfit`, with ports of `refinery.lib.tools.terminalfit` and `textwrap.wrap`.

use num_traits::ToPrimitive;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::text::{expandtabs, is_digit, is_space, is_word, rstrip, splitlines, strip, unicoded};

const WHITESPACE: &[char] = &['\t', '\n', '\x0b', '\x0c', '\r', ' '];

fn is_ws(c: char) -> bool {
    WHITESPACE.contains(&c)
}

/// `[\w!"'&.,?]` of the word separator pattern in `textwrap`.
fn is_word_punct(c: char) -> bool {
    is_word(c) || matches!(c, '!' | '"' | '\'' | '&' | '.' | ',' | '?')
}

/// `[^\d\W]` of the word separator pattern in `textwrap`.
fn is_letter(c: char) -> bool {
    is_word(c) && !is_digit(c)
}

/// Whether the text has at least two dashes at the given position that a word character follows.
fn dashes_then_word(text: &[char], at: usize) -> Option<usize> {
    let mut end = at;
    while end < text.len() && text[end] == '-' {
        end += 1;
    }
    (end - at >= 2 && end < text.len() && is_word(text[end])).then_some(end)
}

/// Splits text into the chunks that `textwrap.TextWrapper._split` produces: a port of what
/// `wordsep_re.split` does, written by hand.
fn split_chunks(text: &[char]) -> Vec<String> {
    let mut chunks = Vec::new();
    let n = text.len();
    let mut at = 0;
    while at < n {
        let start = at;
        if is_ws(text[at]) {
            while at < n && is_ws(text[at]) {
                at += 1;
            }
        } else if let Some(end) = (at > 0 && is_word_punct(text[at - 1])).then(|| dashes_then_word(text, at)).flatten() {
            at = end;
        } else {
            let mut p = at + 1;
            loop {
                // A hyphen after two letters, or after a letter, a hyphen and a letter, if
                // the word continues with letters after it.
                if p < n && text[p] == '-' {
                    let before = (p >= 2 && is_letter(text[p - 2]) && is_letter(text[p - 1]))
                        || (p >= 3 && is_letter(text[p - 3]) && text[p - 2] == '-' && is_letter(text[p - 1]));
                    let after = {
                        let q = p + 1;
                        q < n
                            && is_letter(text[q])
                            && ((q + 1 < n && is_letter(text[q + 1]))
                                || (q + 2 < n && text[q + 1] == '-' && is_letter(text[q + 2])))
                    };
                    if before && after {
                        p += 1;
                        break;
                    }
                }
                if p == n || is_ws(text[p]) {
                    break;
                }
                if is_word_punct(text[p - 1]) && dashes_then_word(text, p).is_some() {
                    break;
                }
                p += 1;
            }
            at = p;
        }
        chunks.push(text[start..at].iter().collect());
    }
    chunks
}

fn length(text: &str) -> i64 {
    text.chars().count() as i64
}

fn blank(text: &str) -> bool {
    text.chars().all(is_space)
}

/// Python's `textwrap.wrap(text, width)` with its default options.
pub fn wrap(text: &str, width: i64) -> Result<Vec<String>> {
    let text: Vec<char> = expandtabs(text, 8).chars().map(|c| if is_ws(c) { ' ' } else { c }).collect();
    let mut chunks = split_chunks(&text);
    if width <= 0 {
        return Err(Error::Value(format!("invalid width {} (must be > 0)", width)));
    }
    let mut lines: Vec<String> = Vec::new();
    chunks.reverse();
    while !chunks.is_empty() {
        let mut line: Vec<String> = Vec::new();
        let mut size = 0;
        if blank(chunks.last().unwrap()) && !lines.is_empty() {
            chunks.pop();
        }
        while let Some(chunk) = chunks.last() {
            let l = length(chunk);
            if size + l <= width {
                size += l;
                line.push(chunks.pop().unwrap());
            } else {
                break;
            }
        }
        if chunks.last().map_or(false, |chunk| length(chunk) > width) {
            // The next chunk is too long to fit on any line: break it.
            let space_left = (width - size) as usize;
            let chunk: Vec<char> = chunks.pop().unwrap().chars().collect();
            let mut end = space_left;
            if chunk.len() > space_left {
                let hyphen = chunk[..space_left].iter().rposition(|c| *c == '-');
                if let Some(hyphen) = hyphen {
                    if hyphen > 0 && chunk[..hyphen].iter().any(|c| *c != '-') {
                        end = hyphen + 1;
                    }
                }
            }
            let end = end.min(chunk.len());
            line.push(chunk[..end].iter().collect());
            chunks.push(chunk[end..].iter().collect());
        }
        if line.last().map_or(false, |last| blank(last)) {
            line.pop();
        }
        if !line.is_empty() {
            lines.push(line.concat());
        }
    }
    Ok(lines)
}

/// Whether the text starts like an item of a numbered list: `^\(\d+\)|\d+[.:;]`.
fn isol(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let digits = |from: usize| chars[from.min(chars.len())..].iter().take_while(|c| is_digit(**c)).count();
    if chars.first() == Some(&'(') {
        let n = digits(1);
        if n > 0 && chars.get(1 + n) == Some(&')') {
            return true;
        }
    }
    let n = digits(0);
    n > 0 && matches!(chars.get(n), Some('.') | Some(':') | Some(';'))
}

fn isul(text: &str) -> bool {
    text.starts_with('-') || text.starts_with('*')
}

fn issp(text: &str) -> bool {
    text.starts_with("  ")
}

fn bulletpoint(line: &str, width: i64) -> Result<String> {
    let mut wrapped = wrap(line, width - 2)?;
    let indent = if isul(line) { "  " } else { "   " };
    for line in wrapped.iter_mut().skip(1) {
        *line = format!("{}{}", indent, line);
    }
    Ok(wrapped.join("\n"))
}

/// A port of `refinery.lib.tools.terminalfit`.
pub fn terminalfit(text: &str, width: i64, parsep: &str) -> Result<String> {
    let text = text.replace('\r', "");
    let mut fitted: Vec<String> = Vec::new();
    for p in text.split("\n\n") {
        if p.starts_with(' ') {
            fitted.push(p.to_string());
            continue;
        }
        let (ol, ul) = (isol(p), isul(p));
        if ol || ul {
            let input_lines = splitlines(p);
            let listed = (ol && input_lines.iter().all(|t| isol(t) || issp(t)))
                || (ul && input_lines.iter().all(|t| isul(t) || issp(t)));
            if listed {
                let mut unwrapped = rstrip(input_lines[0]).to_string();
                let mut lines = Vec::new();
                for line in &input_lines[1..] {
                    if !((ol && isol(line)) || (ul && isul(line))) {
                        unwrapped.push(' ');
                        unwrapped.push_str(strip(line));
                        continue;
                    }
                    lines.push(bulletpoint(&unwrapped, width)?);
                    unwrapped = rstrip(line).to_string();
                }
                lines.push(bulletpoint(&unwrapped, width)?);
                fitted.push(lines.join("\n"));
                continue;
            }
        }
        fitted.push(wrap(p, width)?.join("\n"));
    }
    Ok(fitted.join(parsep))
}

/// The width that `refinery.lib.tools.get_terminal_size` reports when no terminal is attached.
fn terminal_size() -> i64 {
    if let Some(size) = std::env::var("REFINERY_TERM_SIZE").ok().and_then(|v| v.trim().parse::<i64>().ok()) {
        if size > 0 {
            return size;
        }
    }
    99
}

/// Reformat incoming text data to fit a certain width.
#[derive(Default)]
pub struct Termfit;

impl Unit for Termfit {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let too_large = || Error::Value("the width is too large".into());
        let mut width = args.int("width")?.to_i64().ok_or_else(too_large)?;
        if width == 0 {
            width = terminal_size();
        }
        let width = width - args.int("delta")?.to_i64().ok_or_else(too_large)?;
        let parsep = if args.flag("tight") { "\n" } else { "\n\n" };
        out.emit(unicoded(&data.data, |text| terminalfit(text, width, parsep))?);
        Ok(())
    }
}
