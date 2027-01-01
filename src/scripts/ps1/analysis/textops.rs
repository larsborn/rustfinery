//! The .NET library operations PowerShell reaches beyond its arithmetic: a port of
//! `refinery.lib.scripts.ps1.analysis.textops`.
//!
//! The lower layer computes over strings: [`dotnet_regex_pattern`], [`dotnet_regex_replace`],
//! [`reads_alike_from_the_right`], [`dotnet_from_base64`], [`apply_string_method`] (arguments
//! [`MethodArg`], result [`MethodValue`], error [`MethodError`]), [`format_arguments`],
//! [`format_text`], [`dotnet_decoded`], [`stream_reader_text`], [`DOTNET_WHITE_SPACE`]. The
//! upper layer is the same over facts of `super::values`: [`split_operator`], [`split_unary`],
//! [`join_operator`], [`replace_operator`], [`match_operator`], [`like_operator`],
//! [`string_method`], [`convert_method`], [`decoded_text`], [`string_static`], [`math_method`].
//!
//! The regular expressions run on [`strre`], Python's `re` over `str` rebuilt on `crate::pyre`.
//! `DotnetRegexError` and `re.error` are the two arms of [`RegexError`]; a third arm,
//! [`RegexError::Unsupported`], is a pattern the reference answers and `strre` cannot (callers
//! refuse it like an error; see the `strre` documentation).

pub mod strre;

use std::sync::LazyLock;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};

use super::values::decimal::{Context, Decimal, Rounding};
use super::values::{
    array_element, coerced_text, convert, convert_pattern, convert_signed, elements_of, integer_at, integer_of,
    integer_of_digits, invariant_text, pattern_at, text_of, type_of, Fact, Payload, ValueSettings,
};
use crate::json::Json;
use crate::scripts::base::pystr;
use crate::scripts::ps1::data::{dotnet_encoding, named_type, resolve_type, static_overloads, FORMAT_PATTERN};
use crate::scripts::ps1::dotnet::TypeName;
use crate::scripts::ps1::patterns::wildcard_regex;
use strre::{ReError, StrMatch};

/// Why a .NET regex helper does not answer: `DotnetRegexError`, `re.error`, or a pattern
/// `strre` cannot run although the reference does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegexError {
    /// `DotnetRegexError`: the host raises.
    Dotnet,
    /// `re.error`: Python's engine refuses the pattern.
    Re(String),
    /// Not computed here (no Python exception corresponds).
    Unsupported(String),
}

impl RegexError {
    /// The name of the exception class of the reference (`Unsupported` for the third arm).
    pub fn class_name(&self) -> &'static str {
        match self {
            RegexError::Dotnet => "DotnetRegexError",
            RegexError::Re(_) => "error",
            RegexError::Unsupported(_) => "Unsupported",
        }
    }
}

impl From<ReError> for RegexError {
    fn from(error: ReError) -> RegexError {
        match error {
            ReError::Error(message) => RegexError::Re(message),
            ReError::Overflow | ReError::Recursion => RegexError::Dotnet,
            ReError::Unsupported(message) => RegexError::Unsupported(message),
        }
    }
}

/// `_DOTNET_GROUP_MAX`.
const DOTNET_GROUP_MAX: i64 = 2_147_483_647;

/// `_dotnet_replacement(template, text)(m)`: the expansion of the .NET substitution tokens of
/// *template* for the match *m* of *text*; `Err(Dotnet)` where the host raises.
fn dotnet_replacement(template: &[char], text: &str, m: &StrMatch, groupindex: &IndexMap<String, usize>) -> Result<String, RegexError> {
    let mut out = String::new();
    let n = template.len();
    let mut i = 0;
    while i < n {
        let c = template[i];
        if c != '$' || i + 1 >= n {
            out.push(c);
            i += 1;
            continue;
        }
        let tok = template[i + 1];
        match tok {
            '$' => {
                out.push('$');
                i += 2;
            }
            '&' => {
                out.push_str(m.whole());
                i += 2;
            }
            '`' => {
                out.push_str(&text[..m.start()]);
                i += 2;
            }
            '\'' => {
                out.push_str(&text[m.end()..]);
                i += 2;
            }
            '_' => {
                out.push_str(text);
                i += 2;
            }
            '+' => {
                let mut last = "";
                for g in (1..=m.groups()).rev() {
                    if let Some(value) = m.group(g) {
                        last = value;
                        break;
                    }
                }
                out.push_str(last);
                i += 2;
            }
            '{' => {
                let Some(end) = (i + 2..n).find(|&k| template[k] == '}') else {
                    out.push('$');
                    i += 1;
                    continue;
                };
                let name: String = template[i + 2..end].iter().collect();
                let number = if !name.is_empty() && name.chars().all(pystr::is_digit) { integer_of_digits(&name) } else { None };
                if let Some(number) = &number {
                    if *number > BigInt::from(DOTNET_GROUP_MAX) {
                        return Err(RegexError::Dotnet);
                    }
                }
                let found = match &number {
                    Some(number) => {
                        let index = number.to_usize().unwrap_or(usize::MAX);
                        if m.has_group(index) {
                            Some(m.group(index).unwrap_or(""))
                        } else {
                            None
                        }
                    }
                    None => groupindex.get(&name).map(|&index| m.group(index).unwrap_or("")),
                };
                match found {
                    Some(value) => out.push_str(value),
                    None => out.extend(&template[i..end + 1]),
                }
                i = end + 1;
            }
            _ if pystr::is_digit(tok) => {
                let mut j = i + 1;
                while j < n && pystr::is_digit(template[j]) {
                    j += 1;
                }
                let digits: String = template[i + 1..j].iter().collect();
                let Some(number) = integer_of_digits(&digits) else {
                    return Err(RegexError::Dotnet);
                };
                if number > BigInt::from(DOTNET_GROUP_MAX) {
                    return Err(RegexError::Dotnet);
                }
                let index = number.to_usize().unwrap();
                if index <= m.groups() {
                    out.push_str(m.group(index).unwrap_or(""));
                } else {
                    out.extend(&template[i..j]);
                }
                i = j;
            }
            _ => {
                out.push('$');
                i += 1;
            }
        }
    }
    Ok(out)
}

/// `_REGEX_GROUP_NAME.fullmatch(name)`.
fn is_group_name(name: &[char]) -> bool {
    match name.first() {
        Some(&c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    name.iter().all(|&c| c.is_ascii_alphanumeric() || c == '_')
}

/// `_character_class_end`.
fn character_class_end(pattern: &[char], start: usize) -> usize {
    let n = pattern.len();
    let mut j = start + 1;
    if j < n && pattern[j] == '^' {
        j += 1;
    }
    if j < n && pattern[j] == ']' {
        j += 1;
    }
    while j < n && pattern[j] != ']' {
        j += if pattern[j] == '\\' { 2 } else { 1 };
    }
    (j + 1).min(n)
}

/// `_subtracts_a_class`.
fn subtracts_a_class(pattern: &[char], start: usize, end: usize) -> bool {
    let mut j = start + 1;
    while j + 1 < end {
        if pattern[j] == '\\' {
            j += 2;
            continue;
        }
        if pattern[j] == '-' && pattern.get(j + 1) == Some(&'[') {
            return true;
        }
        j += 1;
    }
    false
}

/// `_DOTNET_QUANTIFIER.match(pattern, i)`: `\{\d+(?:,\d*)?\}` with Unicode digits.
fn is_dotnet_quantifier(pattern: &[char], i: usize) -> bool {
    let n = pattern.len();
    let mut j = i + 1;
    let start = j;
    while j < n && pystr::is_decimal(pattern[j]) {
        j += 1;
    }
    if j == start {
        return false;
    }
    if j < n && pattern[j] == ',' {
        j += 1;
        while j < n && pystr::is_decimal(pattern[j]) {
            j += 1;
        }
    }
    j < n && pattern[j] == '}'
}

fn find_char(pattern: &[char], c: char, from: usize) -> Option<usize> {
    (from..pattern.len()).find(|&k| pattern[k] == c)
}

fn starts_with(pattern: &[char], at: usize, prefix: &str) -> bool {
    let mut k = at;
    for c in prefix.chars() {
        if pattern.get(k) != Some(&c) {
            return false;
        }
        k += 1;
    }
    true
}

/// `dotnet_regex_pattern`: the .NET *pattern* rewritten into the dialect of Python's `re`.
pub fn dotnet_regex_pattern(pattern: &str) -> Result<String, RegexError> {
    let p: Vec<char> = pattern.chars().collect();
    let n = p.len();
    let mut out = String::with_capacity(pattern.len());
    let mut named = false;
    let mut unnamed = false;
    let mut i = 0;
    while i < n {
        let c = p[i];
        if c == '\\' {
            if starts_with(&p, i, "\\k<") || starts_with(&p, i, "\\k'") {
                let close = if p[i + 2] == '<' { '>' } else { '\'' };
                let end = find_char(&p, close, i + 3);
                let name: &[char] = match end {
                    Some(e) if e > 0 => &p[i + 3..e],
                    _ => &[],
                };
                if is_group_name(name) {
                    out.push_str("(?P=");
                    out.extend(name);
                    out.push(')');
                    i = end.unwrap() + 1;
                    continue;
                }
            }
            out.extend(&p[i..(i + 2).min(n)]);
            i += 2;
            continue;
        }
        if c == '[' {
            let end = character_class_end(&p, i);
            if subtracts_a_class(&p, i, end) {
                return Err(RegexError::Dotnet);
            }
            out.extend(&p[i..end]);
            i = end;
            continue;
        }
        if c == '{' && !is_dotnet_quantifier(&p, i) {
            out.push_str("\\{");
            i += 1;
            continue;
        }
        if starts_with(&p, i, "(?<") && i + 3 < n && p[i + 3] != '=' && p[i + 3] != '!' {
            let end = find_char(&p, '>', i + 3);
            let name: &[char] = match end {
                Some(e) if e > 0 => &p[i + 3..e],
                _ => &[],
            };
            if is_group_name(name) {
                out.push_str("(?P<");
                out.extend(name);
                out.push('>');
                named = true;
                i = end.unwrap() + 1;
                continue;
            }
        } else if starts_with(&p, i, "(?'") {
            let end = find_char(&p, '\'', i + 3);
            let name: &[char] = match end {
                Some(e) if e > 0 => &p[i + 3..e],
                _ => &[],
            };
            if is_group_name(name) {
                out.push_str("(?P<");
                out.extend(name);
                out.push('>');
                named = true;
                i = end.unwrap() + 1;
                continue;
            }
        }
        if c == '(' && !starts_with(&p, i, "(?") {
            unnamed = true;
        }
        out.push(c);
        i += 1;
    }
    let translated = if named && unnamed { pattern.to_string() } else { out };
    match strre::compile(&translated, 0) {
        Ok(_) => Ok(translated),
        Err(ReError::Overflow | ReError::Recursion) => Err(RegexError::Dotnet),
        Err(ReError::Error(message)) => Err(RegexError::Re(message)),
        // Compiling only parses; the rewrite that may be unsupported happens at match time.
        Err(ReError::Unsupported(message)) => Err(RegexError::Unsupported(message)),
    }
}

/// `re.sub(pattern, function, text, flags=flags)` with a function that may fail.
fn substitute(
    pattern: &str,
    flags: u32,
    text: &str,
    mut piece: impl FnMut(&StrMatch, &IndexMap<String, usize>) -> Result<String, RegexError>,
) -> Result<String, RegexError> {
    let compiled = strre::compile(pattern, flags)?;
    let groupindex = compiled.groupindex().clone();
    compiled.sub_with(text, |m| piece(m, &groupindex))?
}

/// `dotnet_regex_replace`: every match of the .NET *pattern* in *text* replaced with the .NET
/// *replacement*; *flags* are the flags of `re` (`strre::IGNORECASE`, ...).
pub fn dotnet_regex_replace(pattern: &str, replacement: &str, text: &str, flags: u32) -> Result<String, RegexError> {
    let translated = dotnet_regex_pattern(pattern)?;
    let template: Vec<char> = replacement.chars().collect();
    substitute(&translated, flags, text, |m, groupindex| dotnet_replacement(&template, text, m, groupindex))
}

/// `reads_alike_from_the_right`: whether *pattern* matches exactly one character wherever it
/// matches (`_ONE_CHARACTER.fullmatch`).
pub fn reads_alike_from_the_right(pattern: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    match p.len() {
        0 => false,
        1 => p[0] == '.' || !"\\^$.|?*+()[]{}".contains(p[0]),
        2 if p[0] == '\\' => {
            let c = p[1];
            if c == '.' {
                return true;
            }
            !pystr::is_decimal(c) && !"bBAzZGkpP".contains(c)
        }
        _ => {
            if p[0] != '[' || p[p.len() - 1] != ']' {
                return false;
            }
            let mut j = 1;
            let mut tokens = 0;
            while j < p.len() {
                if p[j] == '\\' {
                    if j + 1 >= p.len() {
                        return false;
                    }
                    j += 2;
                    tokens += 1;
                    continue;
                }
                if p[j] == ']' {
                    return tokens > 0 && j == p.len() - 1;
                }
                j += 1;
                tokens += 1;
            }
            false
        }
    }
}

fn base64_value(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => (c - b'A') as u32,
        b'a'..=b'z' => (c - b'a') as u32 + 26,
        b'0'..=b'9' => (c - b'0') as u32 + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

/// `base64.b64encode(octets).decode('ascii')`.
pub fn b64encode(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(octets.len().div_ceil(3) * 4);
    for chunk in octets.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let v = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(v >> 18) as usize & 63] as char);
        out.push(ALPHABET[(v >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(v >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[v as usize & 63] as char } else { '=' });
    }
    out
}

/// `dotnet_from_base64`: what `[Convert]::FromBase64String` decodes, or `None` where it raises
/// (`base64.b64decode(..., validate=True)` after removing space, tab, CR and LF).
pub fn dotnet_from_base64(text: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = text.chars().filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n')).map(|c| c as u32).map(|c| if c < 0x80 { Some(c as u8) } else { None }).collect::<Option<Vec<u8>>>()?;
    let data_len = cleaned.iter().take_while(|&&b| base64_value(b).is_some()).count();
    let pads = cleaned.len() - data_len;
    if pads > 2 || cleaned[data_len..].iter().any(|&b| b != b'=') {
        return None;
    }
    let ok = match (data_len % 4, pads) {
        (0, 0) => true,
        (_, 0) => false,
        (_, _) if data_len == 0 => false,
        (2, 2) | (3, 1) => true,
        _ => false,
    };
    if !ok {
        return None;
    }
    let mut out = Vec::with_capacity(data_len * 3 / 4);
    let mut accumulator: u32 = 0;
    let mut bits = 0;
    for &b in &cleaned[..data_len] {
        accumulator = (accumulator << 6) | base64_value(b).unwrap();
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// An argument of [`apply_string_method`]: the Python `str | int` the reference hands it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MethodArg {
    Int(BigInt),
    Str(String),
}

/// What [`apply_string_method`] answers: `str | int | bool | list[str]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MethodValue {
    Str(String),
    Int(BigInt),
    Bool(bool),
    List(Vec<String>),
}

/// Why [`apply_string_method`] does not answer: `StringMethodError`, or the `TypeError` Python
/// raises for an argument of the wrong kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodError {
    StringMethod,
    Type,
}

impl MethodError {
    pub fn class_name(self) -> &'static str {
        match self {
            MethodError::StringMethod => "StringMethodError",
            MethodError::Type => "TypeError",
        }
    }
}

/// `DOTNET_WHITE_SPACE`: what `Char.IsWhiteSpace` answers for on .NET Framework.
pub const DOTNET_WHITE_SPACE: &str = "\t\n\u{b}\u{c}\r \u{85}\u{a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}";

fn is_dotnet_white_space(c: char) -> bool {
    DOTNET_WHITE_SPACE.contains(c)
}

/// `_is_printable_ascii`.
fn is_printable_ascii(text: &str) -> bool {
    text.chars().all(|c| (' '..='~').contains(&c))
}

fn char_find(haystack: &str, needle: &str) -> i64 {
    match haystack.find(needle) {
        Some(at) => pystr::len(&haystack[..at]) as i64,
        None => -1,
    }
}

/// `apply_string_method`: a `System.String` instance method applied to *s* with arguments
/// already coerced.
pub fn apply_string_method(s: &str, method: &str, args: &[MethodArg]) -> Result<MethodValue, MethodError> {
    use MethodError::{StringMethod as SME, Type};
    let length = pystr::len(s);
    let offset_at = |k: usize| -> Result<usize, MethodError> {
        match &args[k] {
            MethodArg::Int(v) if !v.is_negative() && *v <= BigInt::from(length) => Ok(v.to_usize().unwrap()),
            _ => Err(SME),
        }
    };
    let int_pair = || -> Option<(BigInt, BigInt)> {
        match (&args[0], &args[1]) {
            (MethodArg::Int(a), MethodArg::Int(b)) => Some((a.clone(), b.clone())),
            _ => None,
        }
    };
    match args.len() {
        0 => match method {
            "tostring" => return Ok(MethodValue::Str(s.to_string())),
            "tolower" | "toupper" => {
                if !s.is_ascii() {
                    return Err(SME);
                }
                return Ok(MethodValue::Str(if method == "tolower" { s.to_ascii_lowercase() } else { s.to_ascii_uppercase() }));
            }
            "trim" => return Ok(MethodValue::Str(s.trim_matches(is_dotnet_white_space).to_string())),
            "trimstart" => return Ok(MethodValue::Str(s.trim_start_matches(is_dotnet_white_space).to_string())),
            "trimend" => return Ok(MethodValue::Str(s.trim_end_matches(is_dotnet_white_space).to_string())),
            _ => {}
        },
        1 => {
            if method == "contains" {
                return match &args[0] {
                    MethodArg::Str(needle) => Ok(MethodValue::Bool(s.contains(needle.as_str()))),
                    MethodArg::Int(_) => Err(Type),
                };
            }
            if matches!(method, "startswith" | "endswith" | "indexof") {
                let MethodArg::Str(needle) = &args[0] else {
                    return Err(SME);
                };
                if !(is_printable_ascii(s) && is_printable_ascii(needle)) {
                    return Err(SME);
                }
                return Ok(match method {
                    "startswith" => MethodValue::Bool(s.starts_with(needle.as_str())),
                    "endswith" => MethodValue::Bool(s.ends_with(needle.as_str())),
                    _ => MethodValue::Int(BigInt::from(char_find(s, needle))),
                });
            }
            if method == "split" {
                let separators: String = match &args[0] {
                    MethodArg::Str(text) if !text.is_empty() => text.clone(),
                    MethodArg::Str(_) => DOTNET_WHITE_SPACE.to_string(),
                    MethodArg::Int(v) if v.is_zero() => DOTNET_WHITE_SPACE.to_string(),
                    MethodArg::Int(_) => return Err(Type),
                };
                let parts: Vec<String> = s.split(|c: char| separators.contains(c)).map(str::to_string).collect();
                return Ok(MethodValue::List(parts));
            }
            if method == "substring" {
                let offset = offset_at(0)?;
                return Ok(MethodValue::Str(pystr::slice(s, offset, length).to_string()));
            }
            if method == "remove" {
                let offset = offset_at(0)?;
                if offset == length {
                    return Err(SME);
                }
                return Ok(MethodValue::Str(pystr::slice(s, 0, offset).to_string()));
            }
        }
        2 => {
            if method == "replace" {
                if args[0] == MethodArg::Str(String::new()) {
                    return Err(SME);
                }
                return match (&args[0], &args[1]) {
                    (MethodArg::Str(old), MethodArg::Str(new)) => Ok(MethodValue::Str(s.replace(old.as_str(), new))),
                    _ => Err(Type),
                };
            }
            if method == "substring" || method == "remove" {
                let Some((offset, count)) = int_pair() else {
                    return Err(SME);
                };
                if offset.is_negative() || count.is_negative() || &offset + &count > BigInt::from(length) {
                    return Err(SME);
                }
                let (offset, count) = (offset.to_usize().unwrap(), count.to_usize().unwrap());
                if method == "substring" {
                    return Ok(MethodValue::Str(pystr::slice(s, offset, offset + count).to_string()));
                }
                let mut result = pystr::slice(s, 0, offset).to_string();
                result.push_str(pystr::slice(s, offset + count, length));
                return Ok(MethodValue::Str(result));
            }
            if method == "insert" {
                let offset = offset_at(0)?;
                let MethodArg::Str(inserted) = &args[1] else {
                    return Err(Type);
                };
                let mut result = pystr::slice(s, 0, offset).to_string();
                result.push_str(inserted);
                result.push_str(pystr::slice(s, offset, length));
                return Ok(MethodValue::Str(result));
            }
        }
        _ => {}
    }
    Err(SME)
}

// ------------------------------------------------------------------------------------------------
// Composite formatting
// ------------------------------------------------------------------------------------------------

static STRING: LazyLock<TypeName> = LazyLock::new(|| named_type("System.String"));
static CHAR: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Char"));
static BOOLEAN: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Boolean"));
static BYTE: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Byte"));
static INT16: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Int16"));
static INT32: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Int32"));
static INT64: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Int64"));
static DOUBLE: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Double"));
static DECIMAL: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Decimal"));
static OBJECT: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Object"));
static STRING_ARRAY: LazyLock<TypeName> = LazyLock::new(|| named_type("System.String[]"));
static CHAR_ARRAY: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Char[]"));
static BYTE_ARRAY: LazyLock<TypeName> = LazyLock::new(|| named_type("System.Byte[]"));

/// `_INTEGER_FORMAT_WIDTHS.get(kind)`.
fn integer_format_width(kind: &TypeName) -> Option<u32> {
    const WIDTHS: [(&str, u32); 8] = [
        ("System.Byte", 8),
        ("System.SByte", 8),
        ("System.Int16", 16),
        ("System.UInt16", 16),
        ("System.Int32", 32),
        ("System.UInt32", 32),
        ("System.Int64", 64),
        ("System.UInt64", 64),
    ];
    WIDTHS.iter().find(|(name, _)| named_type(name) == *kind).map(|&(_, w)| w)
}

/// `_UNFORMATTABLE`.
fn is_unformattable(kind: &TypeName) -> bool {
    *kind == *STRING || *kind == *CHAR || *kind == *BOOLEAN
}

/// `_COMPOSITE_NUMBER_STOP`.
const COMPOSITE_NUMBER_STOP: u64 = 1_000_000;

/// `_composite_number`.
fn composite_number(digits: &str) -> Option<u64> {
    let mut value: u64 = 0;
    for digit in digits.chars() {
        if value >= COMPOSITE_NUMBER_STOP {
            return None;
        }
        value = value * 10 + (digit as u64 - 0x30);
    }
    Some(value)
}

/// `_standard_precision`.
fn standard_precision(written: &str) -> Option<usize> {
    let chars: Vec<char> = written.chars().collect();
    let mut value: usize = 0;
    for (position, &digit) in chars.iter().enumerate() {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (digit as usize - 0x30);
        if value >= 10 {
            return if position == chars.len() - 1 { Some(value) } else { None };
        }
    }
    Some(value)
}

fn zfill(text: String, width: usize) -> String {
    let length = pystr::len(&text);
    if length >= width {
        return text;
    }
    let mut out = "0".repeat(width - length);
    out.push_str(&text);
    out
}

/// `_formatted_item`.
fn formatted_item(fact: &Fact, spec: Option<&str>) -> Option<String> {
    if fact.is_null() {
        return Some(String::new());
    }
    let kind = type_of(fact);
    if let Some(kind) = &kind {
        if is_unformattable(kind) {
            return coerced_text(fact);
        }
    }
    let width = kind.as_ref().and_then(integer_format_width)?;
    let number = integer_of(fact)?;
    let Some(spec) = spec.filter(|s| !s.is_empty()) else {
        return Some(number.to_string());
    };
    let code = spec.chars().next().unwrap();
    let rest = &spec[code.len_utf8()..];
    let digits = standard_precision(rest)?;
    match code {
        'X' | 'x' => {
            let mask = (BigInt::from(1) << width) - 1;
            let value: BigInt = number & mask;
            let text = value.to_str_radix(16);
            let text = if code == 'X' { text.to_uppercase() } else { text };
            Some(zfill(text, digits))
        }
        'D' | 'd' => {
            let text = zfill(number.abs().to_string(), digits);
            Some(if number.is_negative() { format!("-{}", text) } else { text })
        }
        _ => None,
    }
}

/// `format_arguments`: the arguments composite formatting reads where one value is given.
pub fn format_arguments(fact: &Fact) -> Option<Vec<Fact>> {
    if fact.is_unknown() {
        return None;
    }
    let elements = elements_of(fact);
    let kind = type_of(fact);
    match (elements, kind) {
        (Some(elements), Some(kind)) => match array_element(&kind) {
            Some(element) if element == *OBJECT || element == *STRING => Some(elements),
            _ => Some(vec![fact.clone()]),
        },
        _ => Some(vec![fact.clone()]),
    }
}

fn pad(text: String, width: usize, left: bool, fill: char) -> String {
    let length = pystr::len(&text);
    if length >= width {
        return text;
    }
    let padding: String = std::iter::repeat_n(fill, width - length).collect();
    if left {
        padding + &text
    } else {
        text + &padding
    }
}

/// `format_text`: what composite formatting writes for *template* over *arguments*.
pub fn format_text(template: &str, arguments: &[Fact]) -> Option<String> {
    let bytes = template.as_bytes();
    let mut out = String::new();
    let mut cursor = 0;
    for m in FORMAT_PATTERN.find_iter(bytes, 0, usize::MAX) {
        let between = &template[cursor..m.start()];
        if between.contains(['{', '}']) {
            return None;
        }
        out.push_str(between);
        cursor = m.end();
        let whole = &template[m.start()..m.end()];
        if whole == "{{" || whole == "}}" {
            out.push_str(&whole[..1]);
            continue;
        }
        let group = |g: usize| m.group(g).map(|b| std::str::from_utf8(b).unwrap());
        let index = composite_number(group(1).unwrap())?;
        if index >= arguments.len() as u64 {
            return None;
        }
        let mut text = formatted_item(&arguments[index as usize], group(3))?;
        if let Some(alignment) = group(2) {
            let width = composite_number(alignment.trim_start_matches('-'))?;
            if width >= COMPOSITE_NUMBER_STOP {
                return None;
            }
            text = pad(text, width as usize, !alignment.starts_with('-'), ' ');
        }
        out.push_str(&text);
    }
    let rest = &template[cursor..];
    if rest.contains(['{', '}']) {
        return None;
    }
    out.push_str(rest);
    Some(out)
}

// ------------------------------------------------------------------------------------------------
// The operators over facts
// ------------------------------------------------------------------------------------------------

fn string(text: impl Into<String>) -> Fact {
    Fact::constant(STRING.clone(), Payload::Str(text.into()))
}

fn boolean(truth: bool) -> Fact {
    Fact::constant(BOOLEAN.clone(), Payload::Bool(truth))
}

/// `_strings`.
fn strings(texts: Vec<String>) -> Fact {
    Fact::tuple(STRING_ARRAY.clone(), texts.into_iter().map(string).collect())
}

/// `_int32`.
fn int32(fact: &Fact) -> Option<BigInt> {
    let outcome = convert(fact, &INT32);
    if outcome.may_throw() {
        None
    } else {
        integer_of(&outcome.value)
    }
}

fn has_type(fact: &Fact, ty: &TypeName) -> bool {
    type_of(fact).is_some_and(|t| t == *ty)
}

/// `_written_text`.
fn written_text(fact: &Fact) -> Option<String> {
    if has_type(fact, &STRING) || has_type(fact, &CHAR) {
        coerced_text(fact)
    } else {
        None
    }
}

/// `_split_arguments`.
fn split_arguments(right: &Fact) -> Option<(Fact, usize)> {
    let Some(elements) = elements_of(right) else {
        return Some((right.clone(), 0));
    };
    if elements.len() == 1 {
        return Some((elements[0].clone(), 0));
    }
    if elements.len() != 2 {
        return None;
    }
    let limit = int32(&elements[1])?;
    if limit == BigInt::from(1) || limit.is_negative() {
        return None;
    }
    let count = if limit.is_zero() { 0 } else { (limit - BigInt::from(1)).to_usize().unwrap() };
    Some((elements[0].clone(), count))
}

fn flags_for(case_sensitive: bool) -> u32 {
    if case_sensitive {
        0
    } else {
        strre::IGNORECASE
    }
}

/// `split_operator`: what `subject -split right` produces.
pub fn split_operator(subject: &Fact, right: &Fact, case_sensitive: bool) -> Fact {
    let items = match elements_of(subject) {
        None => vec![subject.clone()],
        Some(elements) => elements,
    };
    let mut texts = Vec::with_capacity(items.len());
    for one in &items {
        let Some(text) = coerced_text(one) else {
            return Fact::Unknown;
        };
        texts.push(text);
    }
    let Some((delimiter, count)) = split_arguments(right) else {
        return Fact::Unknown;
    };
    let Some(pattern) = coerced_text(&delimiter) else {
        return Fact::Unknown;
    };
    let Ok(translated) = dotnet_regex_pattern(&pattern) else {
        return Fact::Unknown;
    };
    let Ok(compiled) = strre::compile(&translated, flags_for(case_sensitive)) else {
        return Fact::Unknown;
    };
    let mut parts = Vec::new();
    for text in &texts {
        match compiled.split(text, count) {
            Ok(pieces) => parts.extend(pieces.into_iter().flatten()),
            Err(_) => return Fact::Unknown,
        }
    }
    strings(parts)
}

/// `split_unary`: what `-split subject` produces.
pub fn split_unary(subject: &Fact) -> Fact {
    let Some(text) = coerced_text(subject) else {
        return Fact::Unknown;
    };
    let stripped = text.trim_matches(is_dotnet_white_space);
    let parts: Vec<String> = if stripped.is_empty() {
        vec![String::new()]
    } else {
        stripped.split(is_dotnet_white_space).filter(|p| !p.is_empty()).map(str::to_string).collect()
    };
    strings(parts)
}

fn joined_size(texts: &[String], glue: &str) -> usize {
    texts.iter().map(|t| pystr::len(t)).sum::<usize>() + pystr::len(glue) * texts.len().saturating_sub(1)
}

/// `join_operator`: what `items -join separator` produces.
pub fn join_operator(items: &Fact, separator: &Fact, settings: &ValueSettings) -> Fact {
    let glue = coerced_text(separator);
    let parts: Vec<Option<String>> = match elements_of(items) {
        None => vec![coerced_text(items)],
        Some(elements) => elements.iter().map(coerced_text).collect(),
    };
    let Some(glue) = glue else {
        return Fact::Unknown;
    };
    let Some(texts) = parts.into_iter().collect::<Option<Vec<String>>>() else {
        return Fact::Unknown;
    };
    if joined_size(&texts, &glue) > settings.max_size {
        return Fact::Unknown;
    }
    string(texts.join(&glue))
}

/// `replace_operator`: what `subject -replace pattern, replacement` produces.
pub fn replace_operator(subject: &Fact, right: &Fact, case_sensitive: bool, settings: &ValueSettings) -> Fact {
    let text = coerced_text(subject);
    let elements = elements_of(right);
    let (Some(text), Some(elements)) = (text, elements) else {
        return Fact::Unknown;
    };
    if elements.len() != 2 {
        return Fact::Unknown;
    }
    let (Some(pattern), Some(template)) = (coerced_text(&elements[0]), coerced_text(&elements[1])) else {
        return Fact::Unknown;
    };
    let template: Vec<char> = template.chars().collect();
    let mut budget = settings.max_size as i64 - pystr::len(&text) as i64;
    let Ok(translated) = dotnet_regex_pattern(&pattern) else {
        return Fact::Unknown;
    };
    let result = substitute(&translated, flags_for(case_sensitive), &text, |m, groupindex| {
        let piece = dotnet_replacement(&template, &text, m, groupindex)?;
        budget -= pystr::len(&piece) as i64;
        if budget < 0 {
            return Err(RegexError::Unsupported("oversized".into()));
        }
        Ok(piece)
    });
    match result {
        Ok(replaced) => string(replaced),
        Err(_) => Fact::Unknown,
    }
}

/// `match_operator`: whether `subject -match pattern` finds the pattern and the `$Matches` table
/// the find leaves; `None` where this cannot say.
pub fn match_operator(subject: &Fact, pattern: &Fact, case_sensitive: bool) -> Option<(bool, IndexMap<usize, String>)> {
    let text = coerced_text(subject)?;
    let expression = coerced_text(pattern)?;
    let translated = dotnet_regex_pattern(&expression).ok()?;
    let compiled = strre::compile(&translated, flags_for(case_sensitive)).ok()?;
    let found = compiled.search(&text).ok()?;
    let Some(found) = found else {
        return Some((false, IndexMap::new()));
    };
    if !compiled.groupindex().is_empty() {
        return None;
    }
    let mut table = IndexMap::new();
    table.insert(0, found.whole().to_string());
    for index in 1..=compiled.groups() {
        if let Some(captured) = found.group(index) {
            table.insert(index, captured.to_string());
        }
    }
    Some((true, table))
}

/// `like_operator`: what `subject -like pattern` produces for a text on both sides.
pub fn like_operator(subject: &Fact, pattern: &Fact, case_sensitive: bool) -> Fact {
    let (Some(text), Some(wildcard)) = (written_text(subject), written_text(pattern)) else {
        return Fact::Unknown;
    };
    match wildcard_regex(&wildcard, case_sensitive) {
        Some(compiled) => boolean(compiled.is_match(&text)),
        None => Fact::Unknown,
    }
}

/// `_method_argument`.
fn method_argument(fact: &Fact) -> Option<MethodArg> {
    if has_type(fact, &STRING) || has_type(fact, &CHAR) {
        return coerced_text(fact).map(MethodArg::Str);
    }
    if fact.as_constant().is_some() && !has_type(fact, &DECIMAL) {
        return int32(fact).map(MethodArg::Int);
    }
    None
}

/// `_method_result`.
fn method_result(value: MethodValue) -> Fact {
    match value {
        MethodValue::Bool(truth) => boolean(truth),
        MethodValue::Int(number) => integer_at(&INT32, &number),
        MethodValue::List(parts) => strings(parts),
        MethodValue::Str(text) => string(text),
    }
}

/// `_replaced_size`.
fn replaced_size(text: &str, old: &str, new: &str) -> usize {
    let count = text.matches(old).count();
    pystr::len(text) + count * pystr::len(new).saturating_sub(pystr::len(old))
}

/// `string_method`: what calling the instance method *method* on *subject* produces.
pub fn string_method(subject: &Fact, method: &str, args: &[Fact], settings: &ValueSettings) -> Fact {
    let method = pystr::lower(method);
    if has_type(subject, &CHAR) {
        let written = coerced_text(subject);
        return match written {
            Some(written) if method == "tostring" && args.is_empty() => string(written),
            _ => Fact::Unknown,
        };
    }
    let text = text_of(subject);
    let coerced: Vec<Option<MethodArg>> = args.iter().map(method_argument).collect();
    let (Some(text), Some(arguments)) = (text, coerced.into_iter().collect::<Option<Vec<MethodArg>>>()) else {
        return Fact::Unknown;
    };
    if method == "tochararray" && arguments.is_empty() {
        let chars = text.chars().map(|c| Fact::constant(CHAR.clone(), Payload::Str(c.to_string()))).collect();
        return Fact::tuple(CHAR_ARRAY.clone(), chars);
    }
    if (method == "padleft" || method == "padright") && (1..=2).contains(&arguments.len()) {
        return padded(&text, method == "padleft", &arguments, settings);
    }
    if method == "replace" && arguments.len() == 2 {
        let (MethodArg::Str(old), MethodArg::Str(new)) = (&arguments[0], &arguments[1]) else {
            return Fact::Unknown;
        };
        if old.is_empty() || replaced_size(&text, old, new) > settings.max_size {
            return Fact::Unknown;
        }
    }
    match apply_string_method(&text, &method, &arguments) {
        Ok(value) => method_result(value),
        Err(_) => Fact::Unknown,
    }
}

/// `_padded`.
fn padded(text: &str, left: bool, arguments: &[MethodArg], settings: &ValueSettings) -> Fact {
    let MethodArg::Int(width) = &arguments[0] else {
        return Fact::Unknown;
    };
    if width.is_negative() || *width > BigInt::from(settings.max_size) {
        return Fact::Unknown;
    }
    let fill = match arguments.get(1) {
        None => ' ',
        Some(MethodArg::Str(fill)) if pystr::len(fill) == 1 => fill.chars().next().unwrap(),
        Some(_) => return Fact::Unknown,
    };
    string(pad(text.to_string(), width.to_usize().unwrap(), left, fill))
}

/// `_BASED_TARGETS.get(method)`.
fn based_target(method: &str) -> Option<&'static TypeName> {
    Some(match method {
        "tobyte" => &BYTE,
        "toint16" => &INT16,
        "toint32" => &INT32,
        "toint64" => &INT64,
        _ => return None,
    })
}

/// `int(text, radix)` for a text the pattern of that radix has accepted.
fn parse_radix(text: &str, radix: u32) -> Option<BigInt> {
    let body = match radix {
        16 => text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text),
        10 => text.strip_prefix('+').unwrap_or(text),
        _ => text,
    };
    BigInt::parse_bytes(body.as_bytes(), radix)
}

/// `_based_number`.
fn based_number(source: &Fact, base: &Fact, target: &TypeName) -> Fact {
    let text = invariant_text(source);
    let radix = int32(base).and_then(|r| r.to_u32()).filter(|r| matches!(r, 2 | 8 | 10 | 16));
    let (Some(text), Some(radix)) = (text, radix) else {
        return Fact::Unknown;
    };
    if radix == 10 {
        if !convert_signed(&text) {
            return Fact::Unknown;
        }
        return match parse_radix(&text, 10) {
            Some(value) => integer_at(target, &value),
            None => Fact::Unknown,
        };
    }
    if convert_pattern(radix, &text) != Some(true) {
        return Fact::Unknown;
    }
    match parse_radix(&text, radix) {
        Some(value) => pattern_at(target, &value),
        None => Fact::Unknown,
    }
}

/// `convert_method`: what the static method *method* of `System.Convert` produces.
pub fn convert_method(method: &str, args: &[Fact]) -> Fact {
    let method = pystr::lower(method);
    if let Some(target) = based_target(&method) {
        if args.len() == 2 {
            return based_number(&args[0], &args[1], target);
        }
    }
    if args.len() != 1 {
        return Fact::Unknown;
    }
    let argument = &args[0];
    match method.as_str() {
        "tochar" => {
            if has_type(argument, &CHAR) {
                return argument.clone();
            }
            match integer_of(argument).and_then(|code| code.to_u32()).filter(|&code| code <= 0xFFFF) {
                Some(code) => Fact::constant(CHAR.clone(), Payload::Str(pystr::chr(code).unwrap().to_string())),
                None => Fact::Unknown,
            }
        }
        "tostring" => {
            let text = if argument.is_null() { Some(String::new()) } else { invariant_text(argument) };
            text.map_or(Fact::Unknown, string)
        }
        "frombase64string" => {
            let decoded = text_of(argument).and_then(|text| dotnet_from_base64(&text));
            match decoded {
                Some(octets) => Fact::tuple(BYTE_ARRAY.clone(), octets.into_iter().map(|b| Fact::int(&BYTE, b)).collect()),
                None => Fact::Unknown,
            }
        }
        "tobase64string" => match octets(argument) {
            Some(octets) => string(b64encode(&octets)),
            None => Fact::Unknown,
        },
        _ => Fact::Unknown,
    }
}

/// `_octets`: the bytes a collection converts to where a method takes a `Byte[]`.
fn octets(fact: &Fact) -> Option<Vec<u8>> {
    elements_of(fact)?;
    let outcome = convert(fact, &BYTE_ARRAY);
    if outcome.may_throw() {
        return None;
    }
    let converted = elements_of(&outcome.value)?;
    converted.iter().map(|one| integer_of(one).and_then(|n| n.to_u8())).collect()
}

/// `dotnet_decoded`: what `GetString` of `[Text.Encoding]::<encoding>` makes of *octets*.
pub fn dotnet_decoded(encoding: &str, octets: &[u8]) -> Option<String> {
    let codec = dotnet_encoding(&pystr::lower(encoding))?;
    decode_strict(codec, octets)
}

fn decode_strict(codec: &str, octets: &[u8]) -> Option<String> {
    let name = match codec {
        "ascii" => {
            return if octets.is_ascii() { Some(String::from_utf8(octets.to_vec()).unwrap()) } else { None };
        }
        "utf-16-le" => "utf-16le",
        "utf-16-be" => "utf-16be",
        "utf-32-le" => "utf-32le",
        "utf-32-be" => "utf-32be",
        other => other,
    };
    pystr::decode(octets, name, pystr::Errors::Strict).ok()
}

/// `stream_reader_text`: what `ReadToEnd` of a `StreamReader` over *octets* returns, where it was
/// handed `[Text.Encoding]::<encoding>` (`"utf8"` for none).
pub fn stream_reader_text(octets: &[u8], encoding: &str) -> Option<String> {
    const MARKS: [(&[u8], &str); 5] = [
        (b"\xff\xfe\x00\x00", "utf-32-le"),
        (b"\x00\x00\xfe\xff", "utf-32-be"),
        (b"\xef\xbb\xbf", "utf-8"),
        (b"\xff\xfe", "utf-16-le"),
        (b"\xfe\xff", "utf-16-be"),
    ];
    for (mark, codec) in MARKS {
        if octets.starts_with(mark) {
            return decode_strict(codec, &octets[mark.len()..]);
        }
    }
    dotnet_decoded(encoding, octets)
}

/// `decoded_text`: what `GetString` of the named encoding produces from a collection of bytes.
pub fn decoded_text(items: &Fact, encoding: &str) -> Fact {
    let Some(octets) = octets(items) else {
        return Fact::Unknown;
    };
    dotnet_decoded(encoding, &octets).map_or(Fact::Unknown, string)
}

/// `_culture_free_text`.
fn culture_free_text(fact: &Fact) -> Option<String> {
    if fact.is_null() {
        Some(String::new())
    } else {
        invariant_text(fact)
    }
}

/// `_culture_free_texts`.
fn culture_free_texts(facts: &[Fact]) -> Option<Vec<String>> {
    facts.iter().map(culture_free_text).collect()
}

/// `string_static`: what the static method *method* of `System.String` produces.
pub fn string_static(method: &str, args: &[Fact], settings: &ValueSettings) -> Fact {
    let method = pystr::lower(method);
    if method == "isnullorempty" && args.len() == 1 {
        let argument = &args[0];
        if argument.is_null() {
            return boolean(true);
        }
        if argument.as_constant().is_none() || elements_of(argument).is_some() {
            return Fact::Unknown;
        }
        return boolean(text_of(argument).as_deref() == Some(""));
    }
    if method == "join" && args.len() >= 2 {
        let separator = culture_free_text(&args[0]);
        let elements = if args.len() == 2 { elements_of(&args[1]) } else { None };
        let values: Vec<Fact> = match &elements {
            None => args[1..].to_vec(),
            Some(elements) => elements.clone(),
        };
        let texts = culture_free_texts(&values);
        let (Some(separator), Some(texts)) = (separator, texts) else {
            return Fact::Unknown;
        };
        if values.first().is_some_and(Fact::is_null) {
            if elements.is_none() {
                return if args.len() == 2 { Fact::Unknown } else { string("") };
            }
            let kind = type_of(&args[1]);
            match kind.and_then(|k| array_element(&k)) {
                Some(element) if element == *STRING => {}
                _ => return string(""),
            }
        }
        if joined_size(&texts, &separator) > settings.max_size {
            return Fact::Unknown;
        }
        return string(texts.join(&separator));
    }
    if method == "format" && !args.is_empty() {
        let template = text_of(&args[0]);
        let values = if args.len() == 2 { format_arguments(&args[1]) } else { Some(args[1..].to_vec()) };
        let formatted = match (template, values) {
            (Some(template), Some(values)) => format_text(&template, &values),
            _ => None,
        };
        return match formatted {
            Some(text) if pystr::len(&text) <= settings.max_size => string(text),
            _ => Fact::Unknown,
        };
    }
    let texts = culture_free_texts(args);
    let Some(texts) = texts.filter(|t| !t.is_empty()) else {
        return Fact::Unknown;
    };
    if method == "concat" {
        if texts.iter().map(|t| pystr::len(t)).sum::<usize>() > settings.max_size {
            return Fact::Unknown;
        }
        return string(texts.concat());
    }
    Fact::Unknown
}

// ------------------------------------------------------------------------------------------------
// [Math]
// ------------------------------------------------------------------------------------------------

/// `_signature`: the return type and the parameter types of a collected overload.
fn signature(overload: &Json) -> Option<(TypeName, Vec<TypeName>)> {
    let returns = overload.get("returns").and_then(Json::as_str).and_then(|r| resolve_type(r));
    let mut parameters: Vec<(i128, &Json)> = overload
        .get("parameters")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .map(|p| {
            let position = match p.get("position") {
                Some(Json::Int(i)) => i.to_i128().unwrap_or(0),
                _ => 0,
            };
            (position, p)
        })
        .collect();
    parameters.sort_by_key(|(position, _)| *position);
    let mut resolved = Vec::with_capacity(parameters.len());
    for (_, parameter) in parameters {
        resolved.push(parameter.get("type").and_then(Json::as_str).and_then(|t| resolve_type(t))?);
    }
    returns.map(|r| (r, resolved))
}

/// `_bound_overload`.
fn bound_overload(overloads: &[&Json], args: &[Fact]) -> Option<(TypeName, Vec<Fact>)> {
    let signatures: Vec<(TypeName, Vec<TypeName>)> =
        overloads.iter().filter_map(|o| signature(o)).filter(|(_, p)| p.len() == args.len()).collect();
    let given: Vec<Option<TypeName>> = args.iter().map(type_of).collect();
    let mut chosen = signatures
        .iter()
        .find(|(_, parameters)| parameters.iter().zip(&given).all(|(p, g)| g.as_ref() == Some(p)))
        .cloned();
    if chosen.is_none() && signatures.len() == 1 {
        chosen = Some(signatures[0].clone());
    }
    let (returns, parameters) = chosen?;
    let mut bound = Vec::with_capacity(args.len());
    for (argument, parameter) in args.iter().zip(&parameters) {
        let outcome = convert(argument, parameter);
        if outcome.may_throw() || outcome.value.as_constant().is_none() {
            return None;
        }
        bound.push(outcome.value);
    }
    Some((returns, bound))
}

/// A Python number the `[Math]` functions compute with.
#[derive(Clone, Debug)]
enum PyNum {
    Int(BigInt),
    Float(f64),
    Decimal(Decimal),
}

fn py_num(payload: &Payload) -> Option<PyNum> {
    Some(match payload {
        Payload::Int(i) => PyNum::Int(i.clone()),
        Payload::Bool(b) => PyNum::Int(BigInt::from(*b as u8)),
        Payload::Float(f) => PyNum::Float(*f),
        Payload::Decimal(d) => PyNum::Decimal(d.clone()),
        _ => return None,
    })
}

/// `float(int)`; `None` for the `OverflowError`.
fn int_float(value: &BigInt) -> Option<f64> {
    value.to_f64().filter(|f| f.is_finite())
}

/// `_rounded`.
fn rounded(number: &PyNum, rounding: Rounding) -> Option<PyNum> {
    match number {
        PyNum::Decimal(d) => Some(PyNum::Decimal(d.to_integral_value(rounding))),
        PyNum::Int(i) => int_float(i).map(PyNum::Float),
        PyNum::Float(f) => {
            if !f.is_finite() {
                return None;
            }
            let value = match rounding {
                Rounding::Floor => f.floor(),
                Rounding::Ceiling => f.ceil(),
                _ => {
                    let r = f.round();
                    if (f - f.trunc()).abs() == 0.5 {
                        2.0 * (f / 2.0).round()
                    } else {
                        r
                    }
                }
            };
            // `float(math.floor(x))` goes through an int, which has no negative zero.
            Some(PyNum::Float(value + 0.0))
        }
    }
}

fn py_lt(a: &PyNum, b: &PyNum) -> Option<bool> {
    use super::values::decimal::Number;
    let number = |n: &PyNum| match n {
        PyNum::Int(i) => Number::Int(i.clone()),
        PyNum::Float(f) => Number::Float(*f),
        PyNum::Decimal(d) => Number::Decimal(d.clone()),
    };
    Some(number(a).py_cmp(&number(b)) == Some(std::cmp::Ordering::Less))
}

fn compute_math(method: &str, args: &[PyNum]) -> Option<PyNum> {
    match (method, args) {
        ("abs", [x]) => Some(match x {
            PyNum::Int(i) => PyNum::Int(i.abs()),
            PyNum::Float(f) => PyNum::Float(f.abs()),
            PyNum::Decimal(d) => {
                let magnitude = if d.is_negative() { d.copy_negate() } else { d.clone() };
                PyNum::Decimal(magnitude.fix(&Context::default_context())?)
            }
        }),
        ("floor", [x]) => rounded(x, Rounding::Floor),
        ("ceiling", [x]) => rounded(x, Rounding::Ceiling),
        ("round", [x]) => rounded(x, Rounding::HalfEven),
        ("pow", [PyNum::Float(base), PyNum::Float(exponent)]) => {
            let (base, exponent) = (*base, *exponent);
            let value = base.powf(exponent);
            if base.is_finite() && exponent.is_finite() {
                if value.is_nan() || (base == 0.0 && exponent < 0.0) {
                    return None;
                }
                if value.is_infinite() {
                    return None;
                }
            }
            Some(PyNum::Float(value))
        }
        ("sqrt", [PyNum::Float(x)]) => {
            if *x < 0.0 {
                return None;
            }
            Some(PyNum::Float(x.sqrt()))
        }
        ("min", [a, b]) => Some(if py_lt(b, a)? { b.clone() } else { a.clone() }),
        ("max", [a, b]) => Some(if py_lt(a, b)? { b.clone() } else { a.clone() }),
        _ => None,
    }
}

/// `math_method`: what the static method *method* of `System.Math` produces for *args*.
pub fn math_method(method: &str, args: &[Fact]) -> Fact {
    let lowered = pystr::lower(method);
    if !matches!(lowered.as_str(), "abs" | "floor" | "ceiling" | "round" | "pow" | "sqrt" | "min" | "max") {
        return Fact::Unknown;
    }
    let overloads = static_overloads("System.Math", method);
    let Some((returns, arguments)) = bound_overload(&overloads, args) else {
        return Fact::Unknown;
    };
    let Some(numbers) = arguments.iter().map(|a| py_num(&a.as_constant().unwrap().payload)).collect::<Option<Vec<PyNum>>>() else {
        return Fact::Unknown;
    };
    let Some(number) = compute_math(&lowered, &numbers) else {
        return Fact::Unknown;
    };
    if returns == *DOUBLE {
        return match number {
            PyNum::Float(f) if f.is_finite() => Fact::constant(DOUBLE.clone(), Payload::Float(f)),
            _ => Fact::Unknown,
        };
    }
    if returns == *DECIMAL {
        return match number {
            PyNum::Decimal(d) => Fact::constant(DECIMAL.clone(), Payload::Decimal(d)),
            _ => Fact::Unknown,
        };
    }
    match number {
        PyNum::Int(i) => integer_at(&returns, &i),
        _ => Fact::Unknown,
    }
}
