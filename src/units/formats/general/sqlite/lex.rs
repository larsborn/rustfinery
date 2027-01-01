//! The SQL tokenizer of SQLite (`sqlite3GetToken`).

use super::SqlError;

#[derive(Clone, Debug, PartialEq)]
pub enum T {
    /// A bare identifier or keyword.
    Id(String),
    /// An identifier in double quotes; it becomes a string if no column has the name.
    QId(String),
    /// An identifier in brackets or backticks.
    BId(String),
    Str(Vec<u8>),
    Num(String),
    Blob(Vec<u8>),
    /// A parameter; the number is its index (0 for a new anonymous or named one) and the name.
    Var(Option<u32>, String),
    Op(&'static str),
    /// A token that SQLite does not recognize; the message of the error.
    Illegal(String),
    Eof,
}

#[derive(Clone, Debug)]
pub struct Tok {
    pub t: T,
    pub start: usize,
    pub end: usize,
}

fn id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0C | b'\r')
}

/// Tokenizes a statement; whitespace and comments are skipped. The last token is `Eof`.
pub fn tokenize(sql: &str) -> Result<Vec<Tok>, SqlError> {
    let toks = tokenize_prefix(sql);
    if let Some(Tok { t: T::Illegal(msg), .. }) = toks.last() {
        return Err(SqlError::new(msg.clone()));
    }
    Ok(toks)
}

/// Tokenizes as far as possible: an unrecognized token ends the list.
pub fn tokenize_prefix(sql: &str) -> Vec<Tok> {
    match tokenize_inner(sql) {
        Ok(t) => t,
        Err((mut t, msg, at)) => {
            t.push(Tok { t: T::Illegal(msg), start: at, end: at });
            t
        }
    }
}

#[allow(clippy::type_complexity)]
fn tokenize_inner(sql: &str) -> Result<Vec<Tok>, (Vec<Tok>, String, usize)> {
    let z = sql.as_bytes();
    let n = z.len();
    let mut out = Vec::new();
    let mut i = 0;
    let illegal = |from: usize, to: usize| format!("unrecognized token: \"{}\"", &sql[from..to.min(n)]);
    while i < n {
        let c = z[i];
        let start = i;
        if is_space(c) {
            i += 1;
            continue;
        }
        if c == b'-' && i + 1 < n && z[i + 1] == b'-' {
            while i < n && z[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < n && z[i + 1] == b'*' {
            i += 2;
            while i < n && !(z[i] == b'*' && i + 1 < n && z[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        let t: T;
        match c {
            b'\'' | b'"' | b'`' => {
                let mut s = Vec::new();
                i += 1;
                loop {
                    if i >= n {
                        return Err((out, illegal(start, n), start));
                    }
                    if z[i] == c {
                        if i + 1 < n && z[i + 1] == c {
                            s.push(c);
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    s.push(z[i]);
                    i += 1;
                }
                t = match c {
                    b'\'' => T::Str(s),
                    b'"' => T::QId(String::from_utf8_lossy(&s).into_owned()),
                    _ => T::BId(String::from_utf8_lossy(&s).into_owned()),
                };
            }
            b'[' => {
                i += 1;
                while i < n && z[i] != b']' {
                    i += 1;
                }
                if i >= n {
                    return Err((out, illegal(start, n), start));
                }
                t = T::BId(sql[start + 1..i].to_string());
                i += 1;
            }
            b'x' | b'X' if i + 1 < n && z[i + 1] == b'\'' => {
                i += 2;
                let hs = i;
                while i < n && z[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i >= n || z[i] != b'\'' || (i - hs) % 2 != 0 {
                    while i < n && z[i] != b'\'' {
                        i += 1;
                    }
                    if i < n {
                        i += 1;
                    }
                    return Err((out, illegal(start, i), start));
                }
                let hex = &sql[hs..i];
                i += 1;
                t = T::Blob((0..hex.len()).step_by(2).map(|k| u8::from_str_radix(&hex[k..k + 2], 16).unwrap()).collect());
            }
            b'0'..=b'9' | b'.' if c != b'.' || (i + 1 < n && z[i + 1].is_ascii_digit()) => {
                if c == b'0' && i + 2 < n && (z[i + 1] == b'x' || z[i + 1] == b'X') && z[i + 2].is_ascii_hexdigit() {
                    i += 2;
                    while i < n && z[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                } else {
                    while i < n && z[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i < n && z[i] == b'.' {
                        i += 1;
                        while i < n && z[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    if i < n
                        && (z[i] == b'e' || z[i] == b'E')
                        && (i + 1 < n
                            && (z[i + 1].is_ascii_digit() || ((z[i + 1] == b'+' || z[i + 1] == b'-') && i + 2 < n && z[i + 2].is_ascii_digit())))
                    {
                        i += 2;
                        while i < n && z[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                }
                if i < n && id_char(z[i]) {
                    while i < n && id_char(z[i]) {
                        i += 1;
                    }
                    return Err((out, illegal(start, i), start));
                }
                t = T::Num(sql[start..i].to_string());
            }
            b'?' => {
                i += 1;
                while i < n && z[i].is_ascii_digit() {
                    i += 1;
                }
                let digits = &sql[start + 1..i];
                t = T::Var(if digits.is_empty() { None } else { Some(digits.parse().unwrap_or(u32::MAX)) }, sql[start..i].to_string());
            }
            b'$' | b'@' | b':' | b'#' => {
                i += 1;
                let ns = i;
                while i < n && id_char(z[i]) {
                    i += 1;
                }
                if i == ns {
                    return Err((out, illegal(start, i), start));
                }
                t = T::Var(None, sql[start..i].to_string());
            }
            _ if id_char(c) => {
                while i < n && id_char(z[i]) {
                    i += 1;
                }
                t = T::Id(sql[start..i].to_string());
            }
            _ => {
                let two = if i + 1 < n { &z[i..i + 2] } else { &z[i..i + 1] };
                let three = if i + 2 < n { &z[i..i + 3] } else { two };
                let op: &'static str = if three == b"->>" {
                    "->>"
                } else {
                    match two {
                        b"==" => "==",
                        b"!=" => "!=",
                        b"<>" => "<>",
                        b"<=" => "<=",
                        b">=" => ">=",
                        b"||" => "||",
                        b"<<" => "<<",
                        b">>" => ">>",
                        b"->" => "->",
                        _ => match c {
                            b'-' => "-",
                            b'(' => "(",
                            b')' => ")",
                            b';' => ";",
                            b'+' => "+",
                            b'*' => "*",
                            b'/' => "/",
                            b'%' => "%",
                            b'=' => "=",
                            b'<' => "<",
                            b'>' => ">",
                            b',' => ",",
                            b'&' => "&",
                            b'~' => "~",
                            b'|' => "|",
                            b'.' => ".",
                            _ => {
                                let len = if c >= 0x80 { 1 } else { 1 };
                                return Err((out, illegal(start, start + len), start));
                            }
                        },
                    }
                };
                i += op.len();
                t = T::Op(op);
            }
        }
        out.push(Tok { t, start, end: i });
    }
    out.push(Tok { t: T::Eof, start: n, end: n });
    Ok(out)
}
