//! The built-in SQL functions of SQLite 3.45: scalar functions, the math functions, LIKE and
//! GLOB, and the aggregates.

use std::cmp::Ordering;

use super::expr::E;
use super::printf::{quote_real, sql_printf};
use super::value::{compare_total, numeric_affinity, Collation, Val};
use super::SqlError;

#[derive(Clone, Copy, Debug, PartialEq)]
#[allow(unpredictable_function_pointer_comparisons)]
pub enum Scalar {
    Abs,
    Changes,
    Char,
    Coalesce,
    Concat,
    ConcatWs,
    Printf,
    Glob,
    Hex,
    IfNull,
    Iif,
    Instr,
    LastInsertRowid,
    Length,
    Like,
    Likelihood,
    Likely,
    Lower,
    Ltrim,
    Max,
    Min,
    NullIf,
    OctetLength,
    Quote,
    Random,
    RandomBlob,
    Replace,
    Round,
    Rtrim,
    Sign,
    SourceId,
    Version,
    Substr,
    TotalChanges,
    Trim,
    Typeof,
    Subtype,
    Unhex,
    Unicode,
    Unlikely,
    Upper,
    Zeroblob,
    Math1(fn(f64) -> f64),
    Ceil(fn(f64) -> f64),
    Log(u8),
    Math2(fn(f64, f64) -> f64),
    Pi,
    Date(super::datetime::DateFn),
    CompileOptionUsed,
    CompileOptionGet,
    /// `x IS TRUE` (true) and `x IS FALSE` (false)
    IsTruth(bool),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AggKind {
    Count,
    CountStar,
    Sum,
    Total,
    Avg,
    Min,
    Max,
    GroupConcat,
}

pub enum Kind {
    Scalar(Scalar),
    Aggregate(AggKind),
}

pub struct AggSpec {
    pub kind: AggKind,
    pub args: Vec<E>,
    pub distinct: bool,
    pub filter: Option<E>,
    pub coll: Collation,
}

fn degrees(x: f64) -> f64 {
    x * (180.0 / std::f64::consts::PI)
}

fn radians(x: f64) -> f64 {
    x * (std::f64::consts::PI / 180.0)
}

/// Looks up a function by its name and number of arguments.
pub fn lookup(name: &str, n: usize, star: bool) -> Result<Kind, SqlError> {
    use super::datetime::DateFn;
    let lower = name.to_ascii_lowercase();
    let wrong = || SqlError::new(format!("wrong number of arguments to function {}()", name));
    let range = |lo: usize, hi: usize| if n >= lo && n <= hi && !star { Ok(()) } else { Err(wrong()) };
    let scalar = |s: Scalar, lo: usize, hi: usize| range(lo, hi).map(|_| Kind::Scalar(s));
    let any = usize::MAX;
    match lower.as_str() {
        "count" => {
            if star || n == 0 {
                return Ok(Kind::Aggregate(AggKind::CountStar));
            }
            range(1, 1).map(|_| Kind::Aggregate(AggKind::Count))
        }
        "sum" => range(1, 1).map(|_| Kind::Aggregate(AggKind::Sum)),
        "total" => range(1, 1).map(|_| Kind::Aggregate(AggKind::Total)),
        "avg" => range(1, 1).map(|_| Kind::Aggregate(AggKind::Avg)),
        "group_concat" => range(1, 2).map(|_| Kind::Aggregate(AggKind::GroupConcat)),
        "string_agg" => range(2, 2).map(|_| Kind::Aggregate(AggKind::GroupConcat)),
        "min" | "max" => {
            if n == 1 && !star {
                Ok(Kind::Aggregate(if lower == "min" { AggKind::Min } else { AggKind::Max }))
            } else {
                scalar(if lower == "min" { Scalar::Min } else { Scalar::Max }, 2, any)
            }
        }
        "abs" => scalar(Scalar::Abs, 1, 1),
        "changes" => scalar(Scalar::Changes, 0, 0),
        "char" => scalar(Scalar::Char, 0, any),
        "coalesce" => scalar(Scalar::Coalesce, 2, any),
        "concat" => scalar(Scalar::Concat, 1, any),
        "concat_ws" => scalar(Scalar::ConcatWs, 2, any),
        "format" | "printf" => scalar(Scalar::Printf, 0, any),
        "glob" => scalar(Scalar::Glob, 2, 2),
        "hex" => scalar(Scalar::Hex, 1, 1),
        "ifnull" => scalar(Scalar::IfNull, 2, 2),
        "iif" => scalar(Scalar::Iif, 3, 3),
        "instr" => scalar(Scalar::Instr, 2, 2),
        "last_insert_rowid" => scalar(Scalar::LastInsertRowid, 0, 0),
        "length" => scalar(Scalar::Length, 1, 1),
        "like" => scalar(Scalar::Like, 2, 3),
        "likelihood" => scalar(Scalar::Likelihood, 2, 2),
        "likely" => scalar(Scalar::Likely, 1, 1),
        "lower" => scalar(Scalar::Lower, 1, 1),
        "ltrim" => scalar(Scalar::Ltrim, 1, 2),
        "nullif" => scalar(Scalar::NullIf, 2, 2),
        "octet_length" => scalar(Scalar::OctetLength, 1, 1),
        "quote" => scalar(Scalar::Quote, 1, 1),
        "random" => scalar(Scalar::Random, 0, 0),
        "randomblob" => scalar(Scalar::RandomBlob, 1, 1),
        "replace" => scalar(Scalar::Replace, 3, 3),
        "round" => scalar(Scalar::Round, 1, 2),
        "rtrim" => scalar(Scalar::Rtrim, 1, 2),
        "sign" => scalar(Scalar::Sign, 1, 1),
        "sqlite_source_id" => scalar(Scalar::SourceId, 0, 0),
        "sqlite_version" => scalar(Scalar::Version, 0, 0),
        "sqlite_compileoption_used" => scalar(Scalar::CompileOptionUsed, 1, 1),
        "sqlite_compileoption_get" => scalar(Scalar::CompileOptionGet, 1, 1),
        "substr" | "substring" => scalar(Scalar::Substr, 2, 3),
        "total_changes" => scalar(Scalar::TotalChanges, 0, 0),
        "trim" => scalar(Scalar::Trim, 1, 2),
        "typeof" => scalar(Scalar::Typeof, 1, 1),
        "subtype" => scalar(Scalar::Subtype, 1, 1),
        "unhex" => scalar(Scalar::Unhex, 1, 2),
        "unicode" => scalar(Scalar::Unicode, 1, 1),
        "unlikely" => scalar(Scalar::Unlikely, 1, 1),
        "upper" => scalar(Scalar::Upper, 1, 1),
        "zeroblob" => scalar(Scalar::Zeroblob, 1, 1),
        "acos" => scalar(Scalar::Math1(f64::acos), 1, 1),
        "acosh" => scalar(Scalar::Math1(f64::acosh), 1, 1),
        "asin" => scalar(Scalar::Math1(f64::asin), 1, 1),
        "asinh" => scalar(Scalar::Math1(f64::asinh), 1, 1),
        "atan" => scalar(Scalar::Math1(f64::atan), 1, 1),
        "atanh" => scalar(Scalar::Math1(f64::atanh), 1, 1),
        "cos" => scalar(Scalar::Math1(f64::cos), 1, 1),
        "cosh" => scalar(Scalar::Math1(f64::cosh), 1, 1),
        "sin" => scalar(Scalar::Math1(f64::sin), 1, 1),
        "sinh" => scalar(Scalar::Math1(f64::sinh), 1, 1),
        "tan" => scalar(Scalar::Math1(f64::tan), 1, 1),
        "tanh" => scalar(Scalar::Math1(f64::tanh), 1, 1),
        "exp" => scalar(Scalar::Math1(f64::exp), 1, 1),
        "sqrt" => scalar(Scalar::Math1(f64::sqrt), 1, 1),
        "degrees" => scalar(Scalar::Math1(degrees), 1, 1),
        "radians" => scalar(Scalar::Math1(radians), 1, 1),
        "ceil" | "ceiling" => scalar(Scalar::Ceil(f64::ceil), 1, 1),
        "floor" => scalar(Scalar::Ceil(f64::floor), 1, 1),
        "trunc" => scalar(Scalar::Ceil(f64::trunc), 1, 1),
        "ln" => scalar(Scalar::Log(0), 1, 1),
        "log" => scalar(Scalar::Log(1), 1, 2),
        "log10" => scalar(Scalar::Log(1), 1, 1),
        "log2" => scalar(Scalar::Log(2), 1, 1),
        "atan2" => scalar(Scalar::Math2(f64::atan2), 2, 2),
        "pow" | "power" => scalar(Scalar::Math2(f64::powf), 2, 2),
        "mod" => scalar(Scalar::Math2(|a, b| a % b), 2, 2),
        "pi" => scalar(Scalar::Pi, 0, 0),
        "date" => scalar(Scalar::Date(DateFn::Date), 0, any),
        "time" => scalar(Scalar::Date(DateFn::Time), 0, any),
        "datetime" => scalar(Scalar::Date(DateFn::DateTime), 0, any),
        "julianday" => scalar(Scalar::Date(DateFn::JulianDay), 0, any),
        "unixepoch" => scalar(Scalar::Date(DateFn::UnixEpoch), 0, any),
        "strftime" => scalar(Scalar::Date(DateFn::Strftime), 0, any),
        "timediff" => scalar(Scalar::Date(DateFn::TimeDiff), 2, 2),
        "current_time" | "current_date" | "current_timestamp" => Err(SqlError::unsupported("the current time")),
        "load_extension" => Err(SqlError::new("not authorized".into())),
        "sqlite_offset"
        | "json"
        | "json_array"
        | "json_extract"
        | "json_object"
        | "json_valid"
        | "json_type"
        | "json_group_array"
        | "json_group_object"
        | "json_each"
        | "json_tree"
        | "json_quote"
        | "json_insert"
        | "json_replace"
        | "json_set"
        | "json_remove"
        | "json_patch"
        | "json_array_length"
        | "json_error_position"
        | "jsonb"
        | "row_number"
        | "rank"
        | "dense_rank"
        | "ntile"
        | "lag"
        | "lead"
        | "first_value"
        | "last_value"
        | "nth_value"
        | "percent_rank"
        | "cume_dist"
        | "fts5"
        | "highlight"
        | "snippet"
        | "bm25"
        | "matchinfo"
        | "offsets"
        | "rtreenode"
        | "rtreecheck" => Err(SqlError::unsupported(&format!("the function {}", lower))),
        _ => Err(SqlError::new(format!("no such function: {}", name))),
    }
}

/// `sqlite3_value_numeric_type`: text that looks like a number becomes that number.
fn numeric_type(v: &Val) -> Val {
    match v {
        Val::Text(_) => numeric_affinity(v.clone(), false),
        other => other.clone(),
    }
}

fn is_number(v: &Val) -> bool {
    matches!(v, Val::Int(_) | Val::Real(_))
}

fn real(r: f64) -> Val {
    if r.is_nan() {
        Val::Null
    } else {
        Val::Real(r)
    }
}

/// The bytes of a text value up to the first NUL, as C functions see them.
fn cstr(t: &[u8]) -> &[u8] {
    match t.iter().position(|b| *b == 0) {
        Some(p) => &t[..p],
        None => t,
    }
}

fn skip_utf8(z: &[u8], mut i: usize) -> usize {
    if i < z.len() {
        let c = z[i];
        i += 1;
        if c >= 0xC0 {
            while i < z.len() && (z[i] & 0xC0) == 0x80 {
                i += 1;
            }
        }
    }
    i
}

/// `sqlite3Utf8Read` on a NUL-terminated string: the character at `*i` (0 at the end).
pub fn utf8_read(z: &[u8], i: &mut usize) -> u32 {
    let Some(&b) = z.get(*i) else { return 0 };
    *i += 1;
    let mut c = b as u32;
    if c >= 0xC0 {
        const TRANS: [u8; 64] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x00, 0x01, 0x02, 0x03, 0x00, 0x01, 0x00, 0x00,
        ];
        c = TRANS[(c - 0xC0) as usize] as u32;
        while *i < z.len() && (z[*i] & 0xC0) == 0x80 {
            c = (c << 6).wrapping_add((z[*i] & 0x3F) as u32);
            *i += 1;
        }
        if c < 0x80 || (c & 0xFFFF_F800) == 0xD800 || (c & 0xFFFF_FFFE) == 0xFFFE {
            c = 0xFFFD;
        }
    }
    c
}

fn utf8_char_count(z: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < z.len() {
        i = skip_utf8(z, i);
        n += 1;
    }
    n
}

fn encode_utf8(c: u32, out: &mut Vec<u8>) {
    if c < 0x80 {
        out.push(c as u8);
    } else if c < 0x800 {
        out.push(0xC0 | (c >> 6) as u8);
        out.push(0x80 | (c & 0x3F) as u8);
    } else if c < 0x10000 {
        out.push(0xE0 | (c >> 12) as u8);
        out.push(0x80 | ((c >> 6) & 0x3F) as u8);
        out.push(0x80 | (c & 0x3F) as u8);
    } else {
        out.push(0xF0 | (c >> 18) as u8);
        out.push(0x80 | ((c >> 12) & 0x3F) as u8);
        out.push(0x80 | ((c >> 6) & 0x3F) as u8);
        out.push(0x80 | (c & 0x3F) as u8);
    }
}

struct Pattern {
    match_all: u32,
    match_one: u32,
    match_set: u32,
    no_case: bool,
}

const NOMATCH: i32 = 1;
const NOWILDCARDMATCH: i32 = 2;
const MATCH: i32 = 0;

fn to_lower(c: u32) -> u32 {
    if (b'A' as u32..=b'Z' as u32).contains(&c) {
        c + 32
    } else {
        c
    }
}

fn pattern_compare(pat: &[u8], mut pi: usize, s: &[u8], mut si: usize, info: &Pattern, match_other: u32) -> i32 {
    let match_one = info.match_one;
    let match_all = info.match_all;
    let mut escaped: Option<usize> = None;
    let read = |z: &[u8], i: &mut usize| -> u32 {
        match z.get(*i) {
            Some(&b) if b < 0x80 => {
                *i += 1;
                b as u32
            }
            Some(_) => utf8_read(z, i),
            None => 0,
        }
    };
    loop {
        let mut c = read(pat, &mut pi);
        if c == 0 {
            break;
        }
        if c == match_all {
            loop {
                c = read(pat, &mut pi);
                if c == match_all {
                    continue;
                }
                if c == match_one && match_one != 0 {
                    if read(s, &mut si) == 0 {
                        return NOWILDCARDMATCH;
                    }
                    continue;
                }
                break;
            }
            if c == 0 {
                return MATCH;
            } else if c == match_other {
                if info.match_set == 0 {
                    c = read(pat, &mut pi);
                    if c == 0 {
                        return NOWILDCARDMATCH;
                    }
                } else {
                    while si < s.len() {
                        let r = pattern_compare(pat, pi - 1, s, si, info, match_other);
                        if r != NOMATCH {
                            return r;
                        }
                        si = skip_utf8(s, si);
                    }
                    return NOWILDCARDMATCH;
                }
            }
            if c < 0x80 {
                let (stop1, stop2) = if info.no_case { ((c as u8).to_ascii_uppercase(), (c as u8).to_ascii_lowercase()) } else { (c as u8, c as u8) };
                loop {
                    while si < s.len() && s[si] != stop1 && s[si] != stop2 {
                        si += 1;
                    }
                    if si >= s.len() {
                        break;
                    }
                    si += 1;
                    let r = pattern_compare(pat, pi, s, si, info, match_other);
                    if r != NOMATCH {
                        return r;
                    }
                }
            } else {
                loop {
                    let c2 = read(s, &mut si);
                    if c2 == 0 {
                        break;
                    }
                    if c2 != c {
                        continue;
                    }
                    let r = pattern_compare(pat, pi, s, si, info, match_other);
                    if r != NOMATCH {
                        return r;
                    }
                }
            }
            return NOWILDCARDMATCH;
        }
        if c == match_other {
            if info.match_set == 0 {
                c = read(pat, &mut pi);
                if c == 0 {
                    return NOMATCH;
                }
                escaped = Some(pi);
            } else {
                let mut prior_c = 0u32;
                let mut seen = false;
                let mut invert = false;
                let c = read(s, &mut si);
                if c == 0 {
                    return NOMATCH;
                }
                let mut c2 = read(pat, &mut pi);
                if c2 == b'^' as u32 {
                    invert = true;
                    c2 = read(pat, &mut pi);
                }
                if c2 == b']' as u32 {
                    if c == b']' as u32 {
                        seen = true;
                    }
                    c2 = read(pat, &mut pi);
                }
                while c2 != 0 && c2 != b']' as u32 {
                    let next = pat.get(pi).copied().unwrap_or(0);
                    if c2 == b'-' as u32 && next != b']' && next != 0 && prior_c > 0 {
                        c2 = read(pat, &mut pi);
                        if c >= prior_c && c <= c2 {
                            seen = true;
                        }
                        prior_c = 0;
                    } else {
                        if c == c2 {
                            seen = true;
                        }
                        prior_c = c2;
                    }
                    c2 = read(pat, &mut pi);
                }
                if c2 == 0 || !(seen ^ invert) {
                    return NOMATCH;
                }
                continue;
            }
        }
        let c2 = read(s, &mut si);
        if c == c2 {
            continue;
        }
        if info.no_case && to_lower(c) == to_lower(c2) && c < 0x80 && c2 < 0x80 {
            continue;
        }
        if c == match_one && Some(pi) != escaped && c2 != 0 {
            continue;
        }
        return NOMATCH;
    }
    if si >= s.len() {
        MATCH
    } else {
        NOMATCH
    }
}

/// `like(P, S [, E])` and `glob(P, S)`.
pub fn like_glob(glob: bool, pattern: &Val, string: &Val, escape: Option<&Val>) -> Result<Val, SqlError> {
    let zb = pattern.to_text();
    let za = string.to_text();
    if let Some(p) = &zb {
        if p.len() > 50000 {
            return Err(SqlError::new("LIKE or GLOB pattern too complex".into()));
        }
    }
    let mut info = if glob {
        Pattern { match_all: b'*' as u32, match_one: b'?' as u32, match_set: b'[' as u32, no_case: false }
    } else {
        Pattern { match_all: b'%' as u32, match_one: b'_' as u32, match_set: 0, no_case: true }
    };
    let esc_char;
    if let Some(e) = escape {
        let Some(z) = e.to_text() else { return Ok(Val::Null) };
        let z = cstr(&z).to_vec();
        if utf8_char_count(&z) != 1 {
            return Err(SqlError::new("ESCAPE expression must be a single character".into()));
        }
        let mut i = 0;
        esc_char = utf8_read(&z, &mut i);
        if esc_char == info.match_all {
            info.match_all = 0;
        }
        if esc_char == info.match_one {
            info.match_one = 0;
        }
    } else {
        esc_char = info.match_set;
    }
    match (za, zb) {
        (Some(a), Some(b)) => {
            let a = cstr(&a);
            let b = cstr(&b);
            Ok(Val::Int((pattern_compare(b, 0, a, 0, &info, esc_char) == MATCH) as i64))
        }
        _ => Ok(Val::Null),
    }
}

fn trim(v: &Val, set: Option<&Val>, flags: u8) -> Val {
    let Some(input) = v.to_text() else { return Val::Null };
    let chars: Vec<Vec<u8>> = match set {
        None => vec![b" ".to_vec()],
        Some(s) => {
            let Some(z) = s.to_text() else { return Val::Null };
            let z = cstr(&z).to_vec();
            let mut out = Vec::new();
            let mut i = 0;
            while i < z.len() {
                let j = skip_utf8(&z, i);
                out.push(z[i..j].to_vec());
                i = j;
            }
            out
        }
    };
    let mut start = 0;
    let mut end = input.len();
    if !chars.is_empty() {
        if flags & 1 != 0 {
            'outer: while start < end {
                for c in &chars {
                    if c.len() <= end - start && input[start..start + c.len()] == c[..] {
                        start += c.len();
                        continue 'outer;
                    }
                }
                break;
            }
        }
        if flags & 2 != 0 {
            'outer2: while start < end {
                for c in &chars {
                    if c.len() <= end - start && input[end - c.len()..end] == c[..] {
                        end -= c.len();
                        continue 'outer2;
                    }
                }
                break;
            }
        }
    }
    Val::Text(input[start..end].to_vec())
}

fn substr(args: &[Val]) -> Val {
    if args[1].is_null() || (args.len() == 3 && args[2].is_null()) {
        return Val::Null;
    }
    // sqlite3_value_int: the arguments are truncated to 32 bits
    let mut p1 = args[1].to_int() as i32 as i64;
    let blob = matches!(args[0], Val::Blob(_));
    if let Val::Blob(b) = &args[0] {
        if b.is_empty() {
            return Val::Null;
        }
    }
    let z: Vec<u8> = match &args[0] {
        Val::Null => return Val::Null,
        Val::Blob(b) => b.clone(),
        other => other.to_text().unwrap(),
    };
    let zc = if blob { &z[..] } else { cstr(&z) };
    let mut len: i64 = 0;
    if blob {
        len = z.len() as i64;
    } else if p1 < 0 {
        len = utf8_char_count(zc) as i64;
    }
    let mut p2: i64 = if args.len() == 3 { args[2].to_int() as i32 as i64 } else { 1_000_000_000 };
    if p1 < 0 {
        p1 += len;
        if p1 < 0 {
            if p2 < 0 {
                p2 = 0;
            } else {
                p2 += p1;
            }
            p1 = 0;
        }
    } else if p1 > 0 {
        p1 -= 1;
    } else if p2 > 0 {
        p2 -= 1;
    }
    if p2 < 0 {
        if p2 < -p1 {
            p2 = p1;
        } else {
            p2 = -p2;
        }
        p1 -= p2;
    }
    if !blob {
        let mut i = 0;
        while i < zc.len() && p1 > 0 {
            i = skip_utf8(zc, i);
            p1 -= 1;
        }
        let mut j = i;
        while j < zc.len() && p2 > 0 {
            j = skip_utf8(zc, j);
            p2 -= 1;
        }
        Val::Text(zc[i..j].to_vec())
    } else {
        let len = z.len() as i64;
        if p1 >= len {
            p1 = 0;
            p2 = 0;
        } else if p2 > len - p1 {
            p2 = len - p1;
        }
        Val::Blob(z[p1 as usize..(p1 + p2) as usize].to_vec())
    }
}

fn instr(a: &Val, b: &Val) -> Val {
    if a.is_null() || b.is_null() {
        return Val::Null;
    }
    let (hay, needle, is_text) = match (a, b) {
        (Val::Blob(x), Val::Blob(y)) => (x.clone(), y.clone(), false),
        _ => match (a.to_text(), b.to_text()) {
            (Some(x), Some(y)) => (x, y, true),
            _ => return Val::Null,
        },
    };
    let mut n = 1i64;
    if !needle.is_empty() {
        let mut h = 0usize;
        while needle.len() <= hay.len() - h && hay[h..h + needle.len()] != needle[..] {
            n += 1;
            loop {
                h += 1;
                if !(is_text && h < hay.len() && (hay[h] & 0xC0) == 0x80) {
                    break;
                }
            }
            if h > hay.len() {
                break;
            }
        }
        if needle.len() > hay.len().saturating_sub(h) || h > hay.len() {
            n = 0;
        }
    }
    Val::Int(n)
}

fn replace(args: &[Val]) -> Val {
    let Some(s) = args[0].to_text() else { return Val::Null };
    let Some(p) = args[1].to_text() else { return Val::Null };
    if p.is_empty() || p[0] == 0 {
        return Val::Text(s);
    }
    let Some(r) = args[2].to_text() else { return Val::Null };
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if i + p.len() <= s.len() && s[i..i + p.len()] == p[..] {
            out.extend_from_slice(&r);
            i += p.len();
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    Val::Text(out)
}

fn hex(v: &Val) -> Val {
    let bytes = v.to_bytes();
    Val::Text(bytes.iter().map(|b| format!("{:02X}", b)).collect::<String>().into_bytes())
}

fn unhex(args: &[Val]) -> Val {
    let Some(z) = args[0].to_text() else { return Val::Null };
    let pass = match args.get(1) {
        None => Vec::new(),
        Some(p) => match p.to_text() {
            None => return Val::Null,
            Some(p) => p,
        },
    };
    let z = cstr(&z).to_vec();
    let pass_chars: Vec<u32> = {
        let pc = cstr(&pass);
        let mut out = Vec::new();
        let mut i = 0;
        while i < pc.len() {
            out.push(utf8_read(pc, &mut i));
        }
        out
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < z.len() {
        let mut c = z[i];
        while !c.is_ascii_hexdigit() {
            let ch = utf8_read(&z, &mut i);
            if !pass_chars.contains(&ch) {
                return Val::Null;
            }
            if i >= z.len() {
                return Val::Blob(out);
            }
            c = z[i];
        }
        i += 1;
        let Some(&d) = z.get(i) else { return Val::Null };
        i += 1;
        if !d.is_ascii_hexdigit() {
            return Val::Null;
        }
        let hv = |x: u8| (x as char).to_digit(16).unwrap() as u8;
        out.push(hv(c) << 4 | hv(d));
    }
    Val::Blob(out)
}

/// `quote(X)`.
pub fn quote(v: &Val) -> Val {
    Val::Text(match v {
        Val::Null => b"NULL".to_vec(),
        Val::Int(i) => i.to_string().into_bytes(),
        Val::Real(r) => quote_real(*r).into_bytes(),
        Val::Text(t) => {
            let t = cstr(t);
            let mut out = vec![b'\''];
            for &c in t {
                out.push(c);
                if c == b'\'' {
                    out.push(c);
                }
            }
            out.push(b'\'');
            out
        }
        Val::Blob(b) => {
            let mut out = b"X'".to_vec();
            out.extend(b.iter().map(|x| format!("{:02X}", x)).collect::<String>().into_bytes());
            out.push(b'\'');
            out
        }
    })
}

fn round(args: &[Val]) -> Val {
    let mut n: i64 = 0;
    if args.len() == 2 {
        if args[1].is_null() {
            return Val::Null;
        }
        // sqlite3_value_int: 32 bits
        n = (args[1].to_int() as i32 as i64).clamp(0, 30);
    }
    if args[0].is_null() {
        return Val::Null;
    }
    let mut r = args[0].to_real();
    if !(-4503599627370496.0..=4503599627370496.0).contains(&r) {
    } else if n == 0 {
        r = ((r + if r < 0.0 { -0.5 } else { 0.5 }) as i64) as f64;
    } else {
        let f = super::printf::Flags { altform2: true, ..Default::default() };
        let text = super::printf::convert_float(r, super::printf::FloatKind::Float, false, n as i32, 0, f);
        r = super::value::atof(&text).value;
    }
    real(r)
}

pub fn call(f: Scalar, a: &[Val], coll: Collation) -> Result<Val, SqlError> {
    Ok(match f {
        Scalar::Abs => match &a[0] {
            Val::Null => Val::Null,
            Val::Int(i) => {
                if *i == i64::MIN {
                    return Err(SqlError::new("integer overflow".into()));
                }
                Val::Int(i.abs())
            }
            v => {
                let r = v.to_real();
                real(if r < 0.0 { -r } else { r })
            }
        },
        Scalar::Changes | Scalar::TotalChanges | Scalar::LastInsertRowid => Val::Int(0),
        Scalar::Char => {
            let mut out = Vec::new();
            for v in a {
                let x = v.to_int();
                let c = if !(0..=0x10ffff).contains(&x) { 0xfffd } else { x as u32 };
                encode_utf8(c, &mut out);
            }
            Val::Text(out)
        }
        Scalar::Coalesce | Scalar::IfNull => a.iter().find(|v| !v.is_null()).cloned().unwrap_or(Val::Null),
        Scalar::Iif => {
            if a[0].truth() == Some(true) {
                a[1].clone()
            } else {
                a[2].clone()
            }
        }
        Scalar::Concat => {
            let mut out = Vec::new();
            for v in a {
                if let Some(t) = v.to_text() {
                    out.extend_from_slice(&t);
                }
            }
            Val::Text(out)
        }
        Scalar::ConcatWs => {
            let Some(sep) = a[0].to_text() else { return Ok(Val::Null) };
            // empty values are skipped together with their separator
            let mut out = Vec::new();
            for v in &a[1..] {
                if let Some(t) = v.to_text() {
                    if t.is_empty() {
                        continue;
                    }
                    if !out.is_empty() {
                        out.extend_from_slice(&sep);
                    }
                    out.extend_from_slice(&t);
                }
            }
            Val::Text(out)
        }
        Scalar::Printf => match a.first().and_then(|v| v.to_text()) {
            None => Val::Null,
            Some(fmt) => match sql_printf(cstr(&fmt), &a[1..]) {
                Some(t) => Val::Text(t),
                None => Val::Null,
            },
        },
        Scalar::Glob => like_glob(true, &a[0], &a[1], None)?,
        Scalar::Like => like_glob(false, &a[0], &a[1], a.get(2))?,
        Scalar::Hex => hex(&a[0]),
        Scalar::Instr => instr(&a[0], &a[1]),
        Scalar::Length => match &a[0] {
            Val::Null => Val::Null,
            Val::Blob(b) => Val::Int(b.len() as i64),
            Val::Text(t) => Val::Int(utf8_char_count(cstr(t)) as i64),
            v => Val::Int(v.to_text().unwrap().len() as i64),
        },
        Scalar::OctetLength => match &a[0] {
            Val::Null => Val::Null,
            v => Val::Int(v.to_bytes().len() as i64),
        },
        Scalar::Likely | Scalar::Unlikely | Scalar::Likelihood => a[0].clone(),
        Scalar::Lower | Scalar::Upper => match a[0].to_text() {
            None => Val::Null,
            Some(t) => Val::Text(t.iter().map(|b| if f == Scalar::Lower { b.to_ascii_lowercase() } else { b.to_ascii_uppercase() }).collect()),
        },
        Scalar::Ltrim => trim(&a[0], a.get(1), 1),
        Scalar::Rtrim => trim(&a[0], a.get(1), 2),
        Scalar::Trim => trim(&a[0], a.get(1), 3),
        Scalar::Max | Scalar::Min => {
            if a.iter().any(|v| v.is_null()) {
                return Ok(Val::Null);
            }
            let mut best = 0;
            for i in 1..a.len() {
                let c = compare_total(&a[best], &a[i], coll);
                let take = if f == Scalar::Min { c != Ordering::Less } else { c == Ordering::Less };
                if take {
                    best = i;
                }
            }
            a[best].clone()
        }
        Scalar::NullIf => {
            if compare_total(&a[0], &a[1], coll) != Ordering::Equal {
                a[0].clone()
            } else {
                Val::Null
            }
        }
        Scalar::Quote => quote(&a[0]),
        Scalar::Random => return Err(SqlError::unsupported("random()")),
        Scalar::RandomBlob => return Err(SqlError::unsupported("randomblob()")),
        Scalar::Replace => replace(a),
        Scalar::Round => round(a),
        Scalar::Sign => {
            let v = numeric_type(&a[0]);
            if !is_number(&v) {
                Val::Null
            } else {
                let x = v.to_real();
                Val::Int(if x < 0.0 {
                    -1
                } else if x > 0.0 {
                    1
                } else {
                    0
                })
            }
        }
        Scalar::SourceId => Val::text("2024-04-15 13:34:05 8653b758870e6ef0c98d46b3ace27849054af85da891eb121e9aaa537f1e8355"),
        Scalar::Version => Val::text("3.45.3"),
        Scalar::CompileOptionUsed | Scalar::CompileOptionGet => return Err(SqlError::unsupported("compile options")),
        Scalar::Substr => substr(a),
        Scalar::Typeof => Val::text(a[0].type_name()),
        Scalar::Subtype => Val::Int(0),
        Scalar::Unhex => unhex(a),
        Scalar::Unicode => match a[0].to_text() {
            Some(t) if !t.is_empty() && t[0] != 0 => {
                let mut i = 0;
                Val::Int(utf8_read(&t, &mut i) as i64)
            }
            _ => Val::Null,
        },
        Scalar::Zeroblob => {
            let n = a[0].to_int().max(0);
            if n > 1_000_000_000 {
                return Err(SqlError::new("string or blob too big".into()));
            }
            Val::Blob(vec![0; n as usize])
        }
        Scalar::Math1(g) => {
            let v = numeric_type(&a[0]);
            if !is_number(&v) {
                Val::Null
            } else {
                real(g(v.to_real()))
            }
        }
        Scalar::Ceil(g) => match numeric_type(&a[0]) {
            Val::Int(i) => Val::Int(i),
            Val::Real(r) => real(g(r)),
            _ => Val::Null,
        },
        Scalar::Log(kind) => {
            let v = numeric_type(&a[0]);
            if !is_number(&v) {
                return Ok(Val::Null);
            }
            let mut x = v.to_real();
            if x <= 0.0 {
                return Ok(Val::Null);
            }
            if a.len() == 2 {
                let b = x.ln();
                if b <= 0.0 {
                    return Ok(Val::Null);
                }
                let w = numeric_type(&a[1]);
                x = w.to_real();
                if x <= 0.0 {
                    return Ok(Val::Null);
                }
                real(x.ln() / b)
            } else {
                real(match kind {
                    1 => x.log10(),
                    2 => x.log2(),
                    _ => x.ln(),
                })
            }
        }
        Scalar::Math2(g) => {
            let v0 = numeric_type(&a[0]);
            let v1 = numeric_type(&a[1]);
            if !is_number(&v0) || !is_number(&v1) {
                Val::Null
            } else {
                real(g(v0.to_real(), v1.to_real()))
            }
        }
        Scalar::Pi => Val::Real(std::f64::consts::PI),
        Scalar::Date(d) => super::datetime::call(d, a)?,
        Scalar::IsTruth(want) => Val::Int((a[0].truth() == Some(want)) as i64),
    })
}

// ---------------------------------------------------------------------------------------------
// aggregates
// ---------------------------------------------------------------------------------------------

/// The state of one aggregate in one group.
#[derive(Clone)]
pub enum AggState {
    Count(i64),
    Sum { r_sum: f64, r_err: f64, i_sum: i64, cnt: i64, approx: bool, ovrfl: bool },
    MinMax(Option<Val>),
    Concat(Option<Vec<u8>>),
}

impl AggState {
    pub fn new(kind: AggKind) -> AggState {
        match kind {
            AggKind::Count | AggKind::CountStar => AggState::Count(0),
            AggKind::Sum | AggKind::Total | AggKind::Avg => AggState::Sum { r_sum: 0.0, r_err: 0.0, i_sum: 0, cnt: 0, approx: false, ovrfl: false },
            AggKind::Min | AggKind::Max => AggState::MinMax(None),
            AggKind::GroupConcat => AggState::Concat(None),
        }
    }
}

fn kbn_step(r_sum: &mut f64, r_err: &mut f64, r: f64) {
    let s = *r_sum;
    let t = s + r;
    if s.abs() > r.abs() {
        *r_err += (s - t) + r;
    } else {
        *r_err += (r - t) + s;
    }
    *r_sum = t;
}

fn kbn_step_int(r_sum: &mut f64, r_err: &mut f64, v: i64) {
    if v <= -4503599627370496 || v >= 4503599627370496 {
        let sm = v % 16384;
        let big = v - sm;
        kbn_step(r_sum, r_err, big as f64);
        kbn_step(r_sum, r_err, sm as f64);
    } else {
        kbn_step(r_sum, r_err, v as f64);
    }
}

fn kbn_init(v: i64) -> (f64, f64) {
    if v <= -4503599627370496 || v >= 4503599627370496 {
        let sm = v % 16384;
        ((v - sm) as f64, sm as f64)
    } else {
        (v as f64, 0.0)
    }
}

/// Feeds one row to an aggregate; returns whether the bare columns are to be loaded (for
/// `min` and `max`, false if the value did not replace the current best).
pub fn agg_step(kind: AggKind, state: &mut AggState, args: &[Val], coll: Collation) -> bool {
    match (kind, state) {
        (AggKind::CountStar, AggState::Count(n)) => *n += 1,
        (AggKind::Count, AggState::Count(n)) => {
            if !args[0].is_null() {
                *n += 1;
            }
        }
        (_, AggState::Sum { r_sum, r_err, i_sum, cnt, approx, ovrfl }) => {
            let v = numeric_type(&args[0]);
            if !v.is_null() {
                *cnt += 1;
                if !*approx {
                    if let Val::Int(i) = v {
                        match i_sum.checked_add(i) {
                            Some(x) => *i_sum = x,
                            None => {
                                *ovrfl = true;
                                let (s, e) = kbn_init(*i_sum);
                                *r_sum = s;
                                *r_err = e;
                                *approx = true;
                                kbn_step_int(r_sum, r_err, i);
                            }
                        }
                    } else {
                        let (s, e) = kbn_init(*i_sum);
                        *r_sum = s;
                        *r_err = e;
                        *approx = true;
                        kbn_step(r_sum, r_err, v.to_real());
                    }
                } else if let Val::Int(i) = v {
                    kbn_step_int(r_sum, r_err, i);
                } else {
                    *ovrfl = false;
                    kbn_step(r_sum, r_err, v.to_real());
                }
            }
        }
        (k, AggState::MinMax(best)) => {
            let v = &args[0];
            if v.is_null() {
                return best.is_none();
            }
            match best {
                None => *best = Some(v.clone()),
                Some(b) => {
                    let c = compare_total(b, v, coll);
                    let better = if k == AggKind::Max { c == Ordering::Less } else { c == Ordering::Greater };
                    if better {
                        *best = Some(v.clone());
                    } else {
                        return false;
                    }
                }
            }
        }
        (_, AggState::Concat(acc)) => {
            if args[0].is_null() {
                return true;
            }
            match acc {
                None => *acc = Some(Vec::new()),
                Some(s) => {
                    if args.len() == 1 {
                        s.push(b',');
                    } else if let Some(sep) = args[1].to_text() {
                        s.extend_from_slice(&sep);
                    }
                }
            }
            if let Some(t) = args[0].to_text() {
                acc.as_mut().unwrap().extend_from_slice(&t);
            }
        }
        _ => {}
    }
    true
}

pub fn agg_final(kind: AggKind, state: &AggState) -> Result<Val, SqlError> {
    Ok(match state {
        AggState::Count(n) => Val::Int(*n),
        AggState::Sum { r_sum, r_err, i_sum, cnt, approx, ovrfl } => {
            let overflowing = |x: f64| x.is_infinite() || x.is_nan();
            match kind {
                AggKind::Sum => {
                    if *cnt == 0 {
                        Val::Null
                    } else if *approx {
                        if *ovrfl {
                            return Err(SqlError::new("integer overflow".into()));
                        } else if !overflowing(*r_err) {
                            real(r_sum + r_err)
                        } else {
                            real(*r_sum)
                        }
                    } else {
                        Val::Int(*i_sum)
                    }
                }
                AggKind::Avg => {
                    if *cnt == 0 {
                        Val::Null
                    } else {
                        let r = if *approx {
                            if !overflowing(*r_err) {
                                r_sum + r_err
                            } else {
                                *r_sum
                            }
                        } else {
                            *i_sum as f64
                        };
                        real(r / *cnt as f64)
                    }
                }
                _ => {
                    let r = if *approx {
                        if !overflowing(*r_err) {
                            r_sum + r_err
                        } else {
                            *r_sum
                        }
                    } else {
                        *i_sum as f64
                    };
                    real(r)
                }
            }
        }
        AggState::MinMax(best) => best.clone().unwrap_or(Val::Null),
        AggState::Concat(acc) => match acc {
            None => Val::Null,
            Some(s) => Val::Text(s.clone()),
        },
    })
}
