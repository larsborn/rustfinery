//! The formatters that the `hl` units use: `TerminalFormatter`, `Terminal256Formatter` and the
//! colorama formatter of `hl.py`.

use std::collections::HashMap;

use super::data::data;
use super::token::TokenType;
use crate::error::{Error, Result};

/// `str.splitlines(True)`.
pub fn splitlines_keepends(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let end = match c {
            '\r' => {
                if let Some(&(_, '\n')) = it.peek() {
                    it.next();
                    i + 2
                } else {
                    i + 1
                }
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                i + c.len_utf8()
            }
            _ => continue,
        };
        out.push(&s[start..end]);
        start = end;
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn console_code(name: &str) -> &'static str {
    match name {
        "" => "",
        "reset" => "\x1b[39;49;00m",
        "bold" | "white" => "\x1b[01m",
        "faint" => "\x1b[02m",
        "standout" => "\x1b[03m",
        "underline" => "\x1b[04m",
        "blink" => "\x1b[05m",
        "overline" => "\x1b[06m",
        "black" => "\x1b[30m",
        "red" => "\x1b[31m",
        "green" => "\x1b[32m",
        "yellow" => "\x1b[33m",
        "blue" => "\x1b[34m",
        "magenta" => "\x1b[35m",
        "cyan" => "\x1b[36m",
        "gray" => "\x1b[37m",
        "brightblack" => "\x1b[90m",
        "brightred" => "\x1b[91m",
        "brightgreen" => "\x1b[92m",
        "brightyellow" => "\x1b[93m",
        "brightblue" => "\x1b[94m",
        "brightmagenta" => "\x1b[95m",
        "brightcyan" => "\x1b[96m",
        _ => "",
    }
}

/// `pygments.console.ansiformat`.
pub fn ansiformat(attr: &str, text: &str) -> String {
    let mut attr = attr;
    let mut result = String::new();
    let wrapped = |a: &str, c: char| a.len() >= 1 && a.starts_with(c) && a.ends_with(c);
    if wrapped(attr, '+') {
        result.push_str(console_code("blink"));
        attr = &attr[1..attr.len().saturating_sub(1).max(1)];
    }
    if wrapped(attr, '*') {
        result.push_str(console_code("bold"));
        attr = &attr[1..attr.len().saturating_sub(1).max(1)];
    }
    if wrapped(attr, '_') {
        result.push_str(console_code("underline"));
        attr = &attr[1..attr.len().saturating_sub(1).max(1)];
    }
    result.push_str(console_code(attr));
    result.push_str(text);
    result.push_str(console_code("reset"));
    result
}

const TERMINAL_COLORS: &[(&str, &str, &str)] = &[
    ("", "", ""),
    ("Text.Whitespace", "gray", "brightblack"),
    ("Comment", "gray", "brightblack"),
    ("Comment.Preproc", "cyan", "brightcyan"),
    ("Keyword", "blue", "brightblue"),
    ("Keyword.Type", "cyan", "brightcyan"),
    ("Operator.Word", "magenta", "brightmagenta"),
    ("Name.Builtin", "cyan", "brightcyan"),
    ("Name.Function", "green", "brightgreen"),
    ("Name.Namespace", "_cyan_", "_brightcyan_"),
    ("Name.Class", "_green_", "_brightgreen_"),
    ("Name.Exception", "cyan", "brightcyan"),
    ("Name.Decorator", "brightblack", "gray"),
    ("Name.Variable", "red", "brightred"),
    ("Name.Constant", "red", "brightred"),
    ("Name.Attribute", "cyan", "brightcyan"),
    ("Name.Tag", "brightblue", "brightblue"),
    ("Literal.String", "yellow", "yellow"),
    ("Literal.Number", "blue", "brightblue"),
    ("Generic.Deleted", "brightred", "brightred"),
    ("Generic.Inserted", "green", "brightgreen"),
    ("Generic.Heading", "**", "**"),
    ("Generic.Subheading", "*magenta*", "*brightmagenta*"),
    ("Generic.Prompt", "**", "**"),
    ("Generic.Error", "brightred", "brightred"),
    ("Error", "_brightred_", "_brightred_"),
];

/// A formatter.
pub enum Formatter {
    /// `TerminalFormatter(bg=...)`; the flag is true for a dark background.
    Terminal { dark: bool },
    /// `Terminal256Formatter(style=...)`.
    Terminal256 { style: String },
    /// The colorama formatter of `hl.py`.
    Colorama,
}

pub const RESET_ALL: &str = "\x1b[0m";

fn colorama_map() -> HashMap<TokenType, String> {
    const R: &str = "\x1b[91m";
    const C: &str = "\x1b[36m";
    const W: &str = "\x1b[37m";
    const B: &str = "\x1b[90m";
    const BRIGHT: &str = "\x1b[1m";
    let entries: &[(&str, String)] = &[
        ("Text", W.into()),
        ("Comment", B.into()),
        ("Comment.Preproc", B.into()),
        ("Keyword", format!("{}{}", R, BRIGHT)),
        ("Keyword.Constant", R.into()),
        ("Keyword.Type", R.into()),
        ("Operator", R.into()),
        ("Operator.Word", R.into()),
        ("Name", W.into()),
        ("Name.Variable", W.into()),
        ("Name.Function", W.into()),
        ("Name.Class", format!("{}{}", W, BRIGHT)),
        ("Name.Namespace", B.into()),
        ("Name.Attribute", B.into()),
        ("Name.Property", B.into()),
        ("Name.Builtin", R.into()),
        ("Name.Decorator", R.into()),
        ("Name.Tag", R.into()),
        ("Literal.String", C.into()),
        ("Literal.String.Doc", C.into()),
        ("Literal.String.Escape", C.into()),
        ("Literal.String.Interpol", C.into()),
        ("Literal.Number", C.into()),
        ("Literal", C.into()),
        ("Name.Constant", C.into()),
        ("Punctuation", B.into()),
        ("Error", format!("{}{}", R, BRIGHT)),
    ];
    entries.iter().map(|(k, v)| (TokenType::new(k), v.clone())).collect()
}

impl Formatter {
    /// Formats a token stream.
    pub fn format(&self, tokens: &[(TokenType, String)]) -> Result<String> {
        let mut out = String::new();
        match self {
            Formatter::Terminal { dark } => {
                let scheme: HashMap<TokenType, (&str, &str)> = TERMINAL_COLORS
                    .iter()
                    .map(|(k, l, d)| (TokenType::new(k), (*l, *d)))
                    .collect();
                for (ttype, value) in tokens {
                    let mut tt = *ttype;
                    let colors = loop {
                        if let Some(c) = scheme.get(&tt) {
                            break *c;
                        }
                        tt = tt.parent().unwrap_or(TokenType::ROOT);
                    };
                    let color = if *dark { colors.1 } else { colors.0 };
                    for line in splitlines_keepends(value) {
                        let body = line.trim_end_matches('\n');
                        if !color.is_empty() {
                            out.push_str(&ansiformat(color, body));
                        } else {
                            out.push_str(body);
                        }
                        if line.ends_with('\n') {
                            out.push('\n');
                        }
                    }
                }
            }
            Formatter::Terminal256 { style } => {
                let styles = &data().styles;
                let table = styles
                    .get(style)
                    .ok_or_else(|| Error::Value(format!("Could not find style module {:?}", style)))?;
                for (ttype, value) in tokens {
                    let mut tt = *ttype;
                    let mut found = false;
                    while !tt.is_root() {
                        if let Some((on, off)) = table.get(&tt) {
                            let spl: Vec<&str> = value.split('\n').collect();
                            for line in &spl[..spl.len() - 1] {
                                if !line.is_empty() {
                                    out.push_str(on);
                                    out.push_str(line);
                                    out.push_str(off);
                                }
                                out.push('\n');
                            }
                            let last = spl[spl.len() - 1];
                            if !last.is_empty() {
                                out.push_str(on);
                                out.push_str(last);
                                out.push_str(off);
                            }
                            found = true;
                            break;
                        }
                        tt = tt.parent().unwrap_or(TokenType::ROOT);
                    }
                    if !found {
                        out.push_str(value);
                    }
                }
            }
            Formatter::Colorama => {
                let colors = colorama_map();
                for (ttype, value) in tokens {
                    let mut tt = *ttype;
                    let mut cc = None;
                    while !tt.is_root() && cc.is_none() {
                        cc = colors.get(&tt);
                        tt = tt.parent().unwrap_or(TokenType::ROOT);
                    }
                    out.push_str(cc.map_or("\x1b[37m", String::as_str));
                    out.push_str(value);
                    out.push_str(RESET_ALL);
                }
            }
        }
        Ok(out)
    }
}
