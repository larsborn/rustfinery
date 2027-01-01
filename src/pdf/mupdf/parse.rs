//! `pdf-lex.c` and `pdf-parse.c` of MuPDF: the lexer and the parser of objects.

use super::object::{MDict, MObj};

/// A position in a buffer, like an `fz_stream`.
pub struct Cursor<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8], pos: usize) -> Cursor<'a> {
        Cursor { data, pos }
    }

    pub fn read_byte(&mut self) -> Option<u8> {
        let b = self.data.get(self.pos).copied();
        if b.is_some() {
            self.pos += 1;
        }
        b
    }

    pub fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    pub fn unread(&mut self) {
        if self.pos > 0 {
            self.pos -= 1;
        }
    }

    pub fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tok {
    Error,
    Eof,
    OpenArray,
    CloseArray,
    OpenDict,
    CloseDict,
    OpenBrace,
    CloseBrace,
    Name,
    Int,
    Real,
    String,
    Keyword,
    R,
    True,
    False,
    Null,
    Obj,
    EndObj,
    Stream,
    EndStream,
    Xref,
    Trailer,
    StartXref,
    NewObj,
}

/// The value of the last token: `pdf_lexbuf`.
#[derive(Default)]
pub struct LexBuf {
    pub scratch: Vec<u8>,
    pub i: i64,
    pub f: f32,
}

pub fn is_white(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}

pub fn is_delim(c: u8) -> bool {
    matches!(c, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

fn unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'A'..=b'F' => c - b'A' + 10,
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    }
}

fn lex_white(f: &mut Cursor) {
    loop {
        match f.read_byte() {
            Some(c) if is_white(c) => continue,
            Some(_) => {
                f.unread();
                return;
            }
            None => return,
        }
    }
}

fn lex_comment(f: &mut Cursor) {
    while let Some(c) = f.read_byte() {
        if c == b'\n' || c == b'\r' {
            return;
        }
    }
}

/// `acrobat_compatible_atof`.
fn acrobat_atof(s: &[u8]) -> f32 {
    let mut k = 0;
    let mut neg = false;
    while k < s.len() && s[k] == b'-' {
        neg = true;
        k += 1;
    }
    while k < s.len() && s[k] == b'+' {
        k += 1;
    }
    let mut i: u32 = 0;
    while k < s.len() && s[k].is_ascii_digit() {
        i = i.wrapping_mul(10).wrapping_add((s[k] - b'0') as u32);
        k += 1;
    }
    if k < s.len() && s[k] == b'.' {
        let mut v = i as f32;
        let mut n: f32 = 0.0;
        let mut d: f32 = 1.0;
        k += 1;
        while k < s.len() && s[k].is_ascii_digit() {
            n = 10.0 * n + (s[k] - b'0') as f32;
            d *= 10.0;
            k += 1;
        }
        v += n / d;
        if neg {
            -v
        } else {
            v
        }
    } else if neg {
        (i as i32).wrapping_neg() as f32
    } else {
        i as f32
    }
}

/// `fz_atof`: `strtof` of the longest valid prefix, 1 for an underflow to zero or NaN, and
/// clamped to the range of `float`.
pub fn fz_atof(s: &[u8]) -> f32 {
    let mut k = 0;
    while k < s.len() && matches!(s[k], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        k += 1;
    }
    let start = k;
    if k < s.len() && (s[k] == b'+' || s[k] == b'-') {
        k += 1;
    }
    let digits_start = k;
    while k < s.len() && s[k].is_ascii_digit() {
        k += 1;
    }
    let mut mantissa_digits = k - digits_start;
    if k < s.len() && s[k] == b'.' {
        k += 1;
        let f0 = k;
        while k < s.len() && s[k].is_ascii_digit() {
            k += 1;
        }
        mantissa_digits += k - f0;
    }
    if mantissa_digits == 0 {
        return 0.0;
    }
    let mut end = k;
    if k < s.len() && (s[k] == b'e' || s[k] == b'E') {
        let mut e = k + 1;
        if e < s.len() && (s[e] == b'+' || s[e] == b'-') {
            e += 1;
        }
        let e0 = e;
        while e < s.len() && s[e].is_ascii_digit() {
            e += 1;
        }
        if e > e0 {
            end = e;
        }
    }
    let text = std::str::from_utf8(&s[start..end]).unwrap_or("0");
    let value: f64 = text.parse().unwrap_or(0.0);
    let result = value as f32;
    if result == 0.0 && value != 0.0 {
        return 1.0;
    }
    if result.is_nan() {
        return 1.0;
    }
    result.clamp(-f32::MAX, f32::MAX)
}

fn fast_atoi(s: &[u8]) -> i64 {
    let mut k = 0;
    let mut neg = false;
    while k < s.len() && s[k] == b'-' {
        neg = true;
        k += 1;
    }
    while k < s.len() && s[k] == b'+' {
        k += 1;
    }
    let mut i: u64 = 0;
    while k < s.len() && s[k].is_ascii_digit() {
        i = i.wrapping_mul(10).wrapping_add((s[k] - b'0') as u64);
        k += 1;
    }
    if neg {
        (i as i64).wrapping_neg()
    } else {
        i as i64
    }
}

/// The size of the lexer buffer of a document; a number is cut to one byte less.
const LEXBUF_SIZE: usize = 65536;

fn lex_number(f: &mut Cursor, buf: &mut LexBuf, first: u8) -> Tok {
    let mut s: Vec<u8> = vec![first];
    let mut isreal: Option<usize> = if first == b'.' { Some(0) } else { None };
    let neg = first == b'-';
    let mut isbad = false;
    let mut c = f.read_byte();
    if neg {
        while c == Some(b'-') {
            c = f.read_byte();
        }
    }
    let mut terminated: Option<usize> = None;
    while s.len() < LEXBUF_SIZE - 1 {
        match c {
            None => break,
            Some(ch) if is_white(ch) || is_delim(ch) => {
                f.unread();
                break;
            }
            Some(b'.') => {
                if isreal.is_some() {
                    isbad = true;
                }
                isreal = Some(s.len());
                s.push(b'.');
            }
            Some(b'-') => {
                if terminated.is_none() {
                    terminated = Some(s.len());
                }
                s.push(0);
            }
            Some(ch) if ch.is_ascii_digit() => s.push(ch),
            Some(ch) => {
                isbad = true;
                s.push(ch);
            }
        }
        c = f.read_byte();
    }
    let text: Vec<u8> = match terminated {
        Some(t) => s[..t].to_vec(),
        None => s.clone(),
    };
    buf.scratch = text.clone();
    if isbad {
        return Tok::Keyword;
    }
    if let Some(at) = isreal {
        buf.f = if at >= 10 { acrobat_atof(&text) } else { fz_atof(&text) };
        Tok::Real
    } else {
        buf.i = fast_atoi(&text);
        Tok::Int
    }
}

const MAX_NAME: usize = 4095;

fn lex_name(f: &mut Cursor, buf: &mut LexBuf) {
    let mut s: Vec<u8> = Vec::new();
    let mut truncated = false;
    loop {
        if !truncated && s.len() >= MAX_NAME {
            truncated = true;
        }
        let Some(c) = f.read_byte() else { break };
        if is_white(c) || is_delim(c) {
            f.unread();
            break;
        }
        if c == b'#' {
            let mut hex = [0u8; 2];
            let mut ok = true;
            let mut eof = false;
            let mut i = 0;
            while i < 2 {
                match f.peek() {
                    Some(d @ b'0'..=b'9') => {
                        if i == 1 && d == b'0' && hex[0] == 0 {
                            ok = false;
                            break;
                        }
                        f.read_byte();
                        hex[i] = d - b'0';
                    }
                    Some(d @ b'a'..=b'f') => {
                        f.read_byte();
                        hex[i] = d - b'a' + 10;
                    }
                    Some(d @ b'A'..=b'F') => {
                        f.read_byte();
                        hex[i] = d - b'A' + 10;
                    }
                    Some(_) => {
                        ok = false;
                        break;
                    }
                    None => {
                        ok = false;
                        eof = true;
                        break;
                    }
                }
                i += 1;
            }
            if ok {
                if !truncated {
                    s.push((hex[0] << 4) + hex[1]);
                }
            } else {
                if i == 1 && !eof {
                    f.unread();
                }
                if !truncated {
                    s.push(b'#');
                }
            }
            continue;
        }
        if !truncated {
            s.push(c);
        }
    }
    buf.scratch = s;
}

fn lex_string(f: &mut Cursor, buf: &mut LexBuf) -> Tok {
    let mut s: Vec<u8> = Vec::new();
    let mut bal = 1;
    loop {
        let Some(c) = f.read_byte() else { return Tok::Error };
        match c {
            b'(' => {
                bal += 1;
                s.push(c);
            }
            b')' => {
                bal -= 1;
                if bal == 0 {
                    break;
                }
                s.push(c);
            }
            b'\\' => {
                let Some(c) = f.read_byte() else { return Tok::Error };
                match c {
                    b'n' => s.push(b'\n'),
                    b'r' => s.push(b'\r'),
                    b't' => s.push(b'\t'),
                    b'b' => s.push(8),
                    b'f' => s.push(12),
                    b'(' => s.push(b'('),
                    b')' => s.push(b')'),
                    b'\\' => s.push(b'\\'),
                    b'0'..=b'7' => {
                        let mut oct = (c - b'0') as u32;
                        match f.read_byte() {
                            Some(c2 @ b'0'..=b'7') => {
                                oct = oct * 8 + (c2 - b'0') as u32;
                                match f.read_byte() {
                                    Some(c3 @ b'0'..=b'7') => oct = oct * 8 + (c3 - b'0') as u32,
                                    Some(_) => f.unread(),
                                    None => {}
                                }
                            }
                            Some(_) => f.unread(),
                            None => {}
                        }
                        s.push(oct as u8);
                    }
                    b'\n' => {}
                    b'\r' => match f.read_byte() {
                        Some(b'\n') | None => {}
                        Some(_) => f.unread(),
                    },
                    other => s.push(other),
                }
            }
            b'\n' => s.push(0x0a),
            b'\r' => {
                s.push(0x0a);
                match f.read_byte() {
                    Some(b'\n') | None => {}
                    Some(_) => f.unread(),
                }
            }
            other => s.push(other),
        }
    }
    buf.scratch = s;
    Tok::String
}

fn lex_hex_string(f: &mut Cursor, buf: &mut LexBuf) -> Tok {
    let mut s: Vec<u8> = Vec::new();
    let mut a = 0u8;
    let mut x = false;
    loop {
        let Some(c) = f.read_byte() else { return Tok::Error };
        if is_white(c) {
            continue;
        }
        if c == b'>' {
            if x {
                s.push(a.wrapping_mul(16));
            }
            break;
        }
        if x {
            s.push(a.wrapping_mul(16).wrapping_add(unhex(c)));
        } else {
            a = unhex(c);
        }
        x = !x;
    }
    buf.scratch = s;
    Tok::String
}

fn token_from_keyword(key: &[u8]) -> Tok {
    match key {
        b"R" => return Tok::R,
        b"true" => return Tok::True,
        b"trailer" => return Tok::Trailer,
        b"false" => return Tok::False,
        b"null" => return Tok::Null,
        b"newobj" => return Tok::NewObj,
        b"obj" => return Tok::Obj,
        b"endobj" => return Tok::EndObj,
        b"endstream" => return Tok::EndStream,
        b"stream" => return Tok::Stream,
        b"startxref" => return Tok::StartXref,
        b"xref" => return Tok::Xref,
        _ => {}
    }
    // A C string ends at the first NUL byte.
    for &c in key {
        if c == 0 {
            break;
        }
        if !(b' '..=b'~').contains(&c) {
            return Tok::Error;
        }
    }
    Tok::Keyword
}

/// `pdf_lex`; with `strings` false, `pdf_lex_no_string`.
pub fn lex(f: &mut Cursor, buf: &mut LexBuf, strings: bool) -> Tok {
    loop {
        let Some(c) = f.read_byte() else { return Tok::Eof };
        match c {
            c if is_white(c) => lex_white(f),
            b'%' => lex_comment(f),
            b'/' => {
                lex_name(f, buf);
                return Tok::Name;
            }
            b'(' => {
                if !strings {
                    return Tok::Error;
                }
                return lex_string(f, buf);
            }
            b')' => return Tok::Error,
            b'<' => {
                match f.read_byte() {
                    Some(b'<') => return Tok::OpenDict,
                    Some(_) => f.unread(),
                    None => {}
                }
                if !strings {
                    return Tok::Error;
                }
                return lex_hex_string(f, buf);
            }
            b'>' => {
                match f.read_byte() {
                    Some(b'>') => return Tok::CloseDict,
                    Some(_) => f.unread(),
                    None => {}
                }
                return Tok::Error;
            }
            b'[' => return Tok::OpenArray,
            b']' => return Tok::CloseArray,
            b'{' => return Tok::OpenBrace,
            b'}' => return Tok::CloseBrace,
            b'+' | b'-' | b'.' | b'0'..=b'9' => return lex_number(f, buf, c),
            _ => {
                f.unread();
                lex_name(f, buf);
                return token_from_keyword(&buf.scratch);
            }
        }
    }
}

/// A syntax error: MuPDF throws.
#[derive(Debug, Clone)]
pub struct SyntaxError(pub String);

type PResult<T> = Result<T, SyntaxError>;

fn err<T>(m: &str) -> PResult<T> {
    Err(SyntaxError(m.to_string()))
}

/// Names are C strings in MuPDF: they end at the first NUL byte.
fn name_of(scratch: &[u8]) -> Vec<u8> {
    match scratch.iter().position(|b| *b == 0) {
        Some(n) => scratch[..n].to_vec(),
        None => scratch.to_vec(),
    }
}

pub fn parse_array(f: &mut Cursor, buf: &mut LexBuf, depth: usize) -> PResult<MObj> {
    if depth > 256 {
        return err("nesting too deep");
    }
    let mut ary: Vec<MObj> = Vec::new();
    let (mut a, mut b, mut n) = (0i64, 0i64, 0);
    loop {
        let tok = lex(f, buf, true);
        if tok != Tok::Int && tok != Tok::R {
            if n > 0 {
                ary.push(MObj::Int(a));
            }
            if n > 1 {
                ary.push(MObj::Int(b));
            }
            n = 0;
        }
        if tok == Tok::Int && n == 2 {
            ary.push(MObj::Int(a));
            a = b;
            n -= 1;
        }
        match tok {
            Tok::Eof => return err("array not closed before end of file"),
            Tok::CloseArray => return Ok(MObj::Array(ary)),
            Tok::Int => {
                if n == 0 {
                    a = buf.i;
                }
                if n == 1 {
                    b = buf.i;
                }
                n += 1;
            }
            Tok::R => {
                if n != 2 {
                    return err("cannot parse indirect reference in array");
                }
                ary.push(MObj::Ref(a as i32, b as i32));
                n = 0;
            }
            Tok::OpenArray => ary.push(parse_array(f, buf, depth + 1)?),
            Tok::OpenDict => ary.push(parse_dict(f, buf, depth + 1)?),
            Tok::Name => ary.push(MObj::Name(name_of(&buf.scratch))),
            Tok::Real => ary.push(MObj::Real(buf.f)),
            Tok::String => ary.push(MObj::Str(buf.scratch.clone())),
            Tok::True => ary.push(MObj::Bool(true)),
            Tok::False => ary.push(MObj::Bool(false)),
            _ => ary.push(MObj::Null),
        }
    }
}

pub fn parse_dict(f: &mut Cursor, buf: &mut LexBuf, depth: usize) -> PResult<MObj> {
    if depth > 256 {
        return err("nesting too deep");
    }
    let mut dict = MDict::new();
    let mut tok = lex(f, buf, true);
    loop {
        if tok == Tok::CloseDict {
            break;
        }
        if tok == Tok::Keyword && buf.scratch == b"ID" {
            break;
        }
        if tok != Tok::Name {
            return err("invalid key in dict");
        }
        let key = name_of(&buf.scratch);
        let vt = lex(f, buf, true);
        let val = match vt {
            Tok::OpenArray => parse_array(f, buf, depth + 1)?,
            Tok::OpenDict => parse_dict(f, buf, depth + 1)?,
            Tok::Name => MObj::Name(name_of(&buf.scratch)),
            Tok::Real => MObj::Real(buf.f),
            Tok::String => MObj::Str(buf.scratch.clone()),
            Tok::True => MObj::Bool(true),
            Tok::False => MObj::Bool(false),
            Tok::Null => MObj::Null,
            Tok::Int => {
                let a = buf.i;
                let t2 = lex(f, buf, true);
                if t2 == Tok::CloseDict || t2 == Tok::Name || (t2 == Tok::Keyword && buf.scratch == b"ID") {
                    dict.put(&key, MObj::Int(a));
                    tok = t2;
                    continue;
                }
                let mut v = MObj::Null;
                if t2 == Tok::Int {
                    let b = buf.i;
                    if lex(f, buf, true) == Tok::R {
                        v = MObj::Ref(a as i32, b as i32);
                    }
                }
                v
            }
            _ => MObj::Null,
        };
        dict.put(&key, val);
        tok = lex(f, buf, true);
    }
    Ok(MObj::Dict(dict))
}

/// `pdf_parse_stm_obj`: an object in an object stream.
pub fn parse_stm_obj(f: &mut Cursor, buf: &mut LexBuf) -> PResult<MObj> {
    match lex(f, buf, true) {
        Tok::OpenArray => parse_array(f, buf, 0),
        Tok::OpenDict => parse_dict(f, buf, 0),
        Tok::Name => Ok(MObj::Name(name_of(&buf.scratch))),
        Tok::Real => Ok(MObj::Real(buf.f)),
        Tok::String => Ok(MObj::Str(buf.scratch.clone())),
        Tok::True => Ok(MObj::Bool(true)),
        Tok::False => Ok(MObj::Bool(false)),
        Tok::Null => Ok(MObj::Null),
        Tok::Int => Ok(MObj::Int(buf.i)),
        _ => err("unknown token in object stream"),
    }
}

/// The result of `pdf_parse_ind_obj`.
pub struct IndObj {
    pub num: i32,
    pub gen: i32,
    pub obj: MObj,
    /// Where the stream data begins, or 0.
    pub stm_ofs: usize,
}

/// `pdf_parse_ind_obj`; the flag tells whether a failure should trigger a repair.
pub fn parse_ind_obj(f: &mut Cursor, buf: &mut LexBuf) -> Result<IndObj, (SyntaxError, bool)> {
    if lex(f, buf, true) != Tok::Int {
        return Err((SyntaxError("expected object number".into()), true));
    }
    let num = buf.i;
    if !(0..=8388607).contains(&num) {
        return Err((SyntaxError("object number out of range".into()), false));
    }
    if lex(f, buf, true) != Tok::Int {
        return Err((SyntaxError("expected generation number".into()), true));
    }
    let gen = buf.i;
    if !(0..65536).contains(&gen) {
        return Err((SyntaxError("invalid generation number".into()), true));
    }
    if lex(f, buf, true) != Tok::Obj {
        return Err((SyntaxError("expected 'obj' keyword".into()), true));
    }
    let mut read_next = true;
    let tok;
    let obj = match lex(f, buf, true) {
        Tok::OpenArray => parse_array(f, buf, 0).map_err(|e| (e, false))?,
        Tok::OpenDict => parse_dict(f, buf, 0).map_err(|e| (e, false))?,
        Tok::Name => MObj::Name(name_of(&buf.scratch)),
        Tok::Real => MObj::Real(buf.f),
        Tok::String => MObj::Str(buf.scratch.clone()),
        Tok::True => MObj::Bool(true),
        Tok::False => MObj::Bool(false),
        Tok::Null => MObj::Null,
        Tok::Int => {
            let a = buf.i;
            tok = lex(f, buf, true);
            if tok == Tok::Stream || tok == Tok::EndObj {
                read_next = false;
                let obj = MObj::Int(a);
                return Ok(finish_ind(f, buf, num as i32, gen as i32, obj, read_next, tok));
            } else if tok == Tok::Int {
                let b = buf.i;
                if lex(f, buf, true) == Tok::R {
                    let obj = MObj::Ref(a as i32, b as i32);
                    return Ok(finish_ind(f, buf, num as i32, gen as i32, obj, true, Tok::Eof));
                }
            }
            return Err((SyntaxError("expected 'R' keyword".into()), false));
        }
        Tok::EndObj => {
            return Ok(finish_ind(f, buf, num as i32, gen as i32, MObj::Null, false, Tok::EndObj));
        }
        _ => return Err((SyntaxError("syntax error in object".into()), false)),
    };
    Ok(finish_ind(f, buf, num as i32, gen as i32, obj, read_next, Tok::Eof))
}

fn finish_ind(f: &mut Cursor, buf: &mut LexBuf, num: i32, gen: i32, obj: MObj, read_next: bool, tok: Tok) -> IndObj {
    let tok = if read_next { lex(f, buf, true) } else { tok };
    let mut stm_ofs = 0;
    if tok == Tok::Stream {
        let mut c = f.read_byte();
        while c == Some(b' ') {
            c = f.read_byte();
        }
        if c == Some(b'\r') {
            if f.peek() == Some(b'\n') {
                f.read_byte();
            }
        }
        stm_ofs = f.pos;
    }
    IndObj { num, gen, obj, stm_ofs }
}
