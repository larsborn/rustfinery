//! Character predicates and case mappings of CPython for str patterns and str methods.

use super::tables;

fn in_ranges(table: &[(u32, u32)], c: u32) -> bool {
    match table.binary_search_by(|&(lo, _)| lo.cmp(&c)) {
        Ok(_) => true,
        Err(0) => false,
        Err(i) => c <= table[i - 1].1,
    }
}

fn mapped(table: &[(u32, u32)], c: u32) -> u32 {
    match table.binary_search_by(|&(k, _)| k.cmp(&c)) {
        Ok(i) => table[i].1,
        Err(_) => c,
    }
}

/// `str.isalnum` for one character.
pub fn is_alnum(c: u32) -> bool {
    if c < 128 {
        return (c as u8).is_ascii_alphanumeric();
    }
    in_ranges(tables::ALNUM, c)
}

/// `str.isalpha` for one character.
pub fn is_alpha(c: u32) -> bool {
    if c < 128 {
        return (c as u8).is_ascii_alphabetic();
    }
    in_ranges(tables::ALPHA, c)
}

/// `str.isdecimal` for one character; `\d` of str patterns.
pub fn is_decimal(c: u32) -> bool {
    if c < 128 {
        return (c as u8).is_ascii_digit();
    }
    in_ranges(tables::DECIMAL, c)
}

/// `str.isdigit` for one character.
pub fn is_digit(c: u32) -> bool {
    if c < 128 {
        return (c as u8).is_ascii_digit();
    }
    in_ranges(tables::DIGIT, c)
}

/// `str.isspace` for one character; `\s` of str patterns.
pub fn is_space(c: u32) -> bool {
    if c < 128 {
        return matches!(c, 0x09..=0x0D | 0x1C..=0x20);
    }
    in_ranges(tables::SPACE, c)
}

/// `str.isprintable` for one character.
pub fn is_printable(c: u32) -> bool {
    in_ranges(tables::PRINTABLE, c)
}

/// `\w` of str patterns.
pub fn is_word(c: u32) -> bool {
    c == 0x5F || is_alnum(c)
}

/// Whether a character can start an identifier.
pub fn is_id_start(c: u32) -> bool {
    in_ranges(tables::IDSTART, c)
}

/// Whether a character can continue an identifier.
pub fn is_id_continue(c: u32) -> bool {
    in_ranges(tables::IDCONT, c)
}

/// `_sre.unicode_iscased`.
pub fn is_cased(c: u32) -> bool {
    in_ranges(tables::CASED, c)
}

/// `_sre.unicode_tolower`.
pub fn lower(c: u32) -> u32 {
    if c < 128 {
        return (c as u8).to_ascii_lowercase() as u32;
    }
    mapped(tables::LOWER, c)
}

/// The upper case of `_sre`: the first character of `str.upper`.
pub fn upper(c: u32) -> u32 {
    if c < 128 {
        return (c as u8).to_ascii_uppercase() as u32;
    }
    mapped(tables::UPPER, c)
}

/// `re._casefix._EXTRA_CASES`: characters that are equal to a lower case character without
/// being its lower case.
pub fn extra_cases(c: u32) -> Option<&'static [u32]> {
    tables::EXTRA_CASES.binary_search_by(|(k, _)| k.cmp(&c)).ok().map(|i| tables::EXTRA_CASES[i].1)
}

fn push_case(out: &mut String, c: char, full: impl Fn(u32) -> Option<&'static str>, simple: &[(u32, u32)]) {
    let code = c as u32;
    if let Some(s) = full(code) {
        out.push_str(s);
        return;
    }
    out.push(char::from_u32(mapped(simple, code)).unwrap_or(c));
}

fn full_case(c: u32, upper: bool) -> Option<&'static str> {
    let i = tables::FULLCASE.binary_search_by(|(k, _, _)| k.cmp(&c)).ok()?;
    let (_, lo, up) = tables::FULLCASE[i];
    let s = if upper { up } else { lo };
    (s.chars().count() > 1).then_some(s)
}

/// `str.lower`, except for the final sigma rule.
pub fn str_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else {
            push_case(&mut out, c, |k| full_case(k, false), tables::STRLOWER);
        }
    }
    out
}

/// `str.upper`.
pub fn str_upper(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_uppercase());
        } else {
            push_case(&mut out, c, |k| full_case(k, true), tables::STRUPPER);
        }
    }
    out
}
