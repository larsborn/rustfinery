use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::unit::{Out, Unit};

use super::common;

/// The body of a here-string `@"` ... `"@`, if the text is one.
fn here_string(chars: &[char]) -> Option<String> {
    let n = chars.len();
    if n < 6 || chars[0] != '@' || !matches!(chars[1], '"' | '\'') {
        return None;
    }
    if chars[n - 1] != '@' || chars[n - 2] != chars[1] || !matches!(chars[n - 3], '\r' | '\n') {
        return None;
    }
    // After the opening quote, whitespace may precede the line break; as little as possible of it
    // is skipped.
    let mut k = 2;
    while k + 1 <= n - 3 {
        if matches!(chars[k], '\r' | '\n') {
            return Some(chars[k + 1..n - 3].iter().collect());
        }
        if !common::is_space_char(chars[k]) {
            return None;
        }
        k += 1;
    }
    None
}

fn unescape(text: &str) -> Result<String> {
    let chars: Vec<char> = text.chars().collect();
    if let Some(body) = here_string(&chars) {
        return Ok(body);
    }
    let quote = chars[0];
    if !matches!(quote, '\'' | '"') || chars[chars.len() - 1] != quote {
        return Err(Error::Value(
            "No quotes found at beginning of input. To escape a PowerShell string, the quotes must be included \
             because quote escaping depends on whether a single or double quote was used."
                .into(),
        ));
    }
    let body = if chars.len() >= 2 { &chars[1..chars.len() - 1] } else { &[][..] };
    let mut unescaped = String::with_capacity(text.len());
    if quote == '"' {
        let mut k = 0;
        while k < body.len() {
            match body.get(k + 1) {
                Some(&c) if body[k] == '`' && c != '\n' => {
                    unescaped.push(match c {
                        '0' => '\0',
                        'a' => '\x07',
                        'b' => '\x08',
                        'f' => '\x0c',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'v' => '\x0b',
                        other => other,
                    });
                    k += 2;
                }
                _ => {
                    unescaped.push(body[k]);
                    k += 1;
                }
            }
        }
    } else {
        unescaped.extend(body);
    }
    let double: String = [quote, quote].iter().collect();
    Ok(unescaped.replace(&double, &quote.to_string()))
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '`' => out.push_str("``"),
            '$' => out.push_str("`$"),
            '\0' => out.push_str("`0"),
            '\x07' => out.push_str("`a"),
            '\x08' => out.push_str("`b"),
            '\x0c' => out.push_str("`f"),
            '\n' => out.push_str("`n"),
            '\r' => out.push_str("`r"),
            '\t' => out.push_str("`t"),
            '\x0b' => out.push_str("`v"),
            '\'' => out.push_str("`'"),
            '"' => out.push_str("\"\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Convert from and to PowerShell (PS1) string literals using backtick escape sequences.
#[derive(Default)]
pub struct Escps;

impl Unit for Escps {
    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::unicoded(&data.data, unescape)?);
        Ok(())
    }

    fn reverse(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        out.emit(common::unicoded(&data.data, |text| Ok(escape(text)))?);
        Ok(())
    }
}
