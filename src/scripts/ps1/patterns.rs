//! The wildcard patterns of PowerShell: a port of `refinery.lib.scripts.ps1.patterns`.
//!
//! API (names of the reference):
//!
//! - [`wildcard_regex`]`(pattern, case_sensitive) -> Option<WildcardRegex>`: the expression 5.1
//!   compiles a pattern to, `None` for a pattern 5.1 rejects. The reference returns a compiled
//!   `re.Pattern` and every caller only asks `regex.match(name)`; here that is
//!   [`WildcardRegex::is_match`] (alias `match_`).
//! - [`is_wildcard_pattern`]`(text) -> bool`, [`literal_name`]`(text) -> Option<String>`,
//!   [`wildcard_may_end_with`]`(pattern, suffix) -> bool`.
//!
//! The reference compiles `^head(?>.*?seg)....*tail\Z` with `re.DOTALL | re.IGNORECASE` over a
//! `str`. `crate::pyre` matches byte strings with ASCII case folding, so it cannot read that
//! expression; the expression is instead executed directly: every segment between two stars has
//! a fixed width, the atomic groups commit to the earliest place a segment matches, and each
//! character is compared exactly as `_sre` compares it under `IGNORECASE` for a `str` pattern
//! (`Py_UNICODE_TOLOWER`, `Py_UNICODE_TOUPPER` and `re._casefix`, from tables generated off the
//! reference interpreter, `data/unicase.rs`, by `temp/ps1/data/gen_unicase.py`).

use crate::scripts::base::pystr;

#[allow(dead_code)]
mod unicase {
    include!("data/unicase.rs");
}

const ESCAPE: char = '`';

fn lookup_u32(table: &[(u32, u32)], code: u32) -> Option<u32> {
    table.binary_search_by_key(&code, |&(k, _)| k).ok().map(|i| table[i].1)
}

/// `Py_UNICODE_TOLOWER` on a code point.
fn sre_lower(code: u32) -> u32 {
    lookup_u32(unicase::SIMPLE_LOWER, code).unwrap_or(code)
}

/// `Py_UNICODE_TOUPPER` on a code point.
fn sre_upper(code: u32) -> u32 {
    lookup_u32(unicase::SIMPLE_UPPER, code).unwrap_or(code)
}

/// `_sre.unicode_iscased`.
fn sre_iscased(code: u32) -> bool {
    sre_lower(code) != code || sre_upper(code) != code
}

fn extra_cases(code: u32) -> &'static [u32] {
    match unicase::EXTRA_CASES.binary_search_by_key(&code, |&(k, _)| k) {
        Ok(i) => unicase::EXTRA_CASES[i].1,
        Err(_) => &[],
    }
}

/// `str.casefold` of one character, as code points.
fn casefold_char(c: char) -> Vec<u32> {
    let code = pystr::ord(c);
    match unicase::CASEFOLD.binary_search_by_key(&code, |&(k, _)| k) {
        Ok(i) => unicase::CASEFOLD[i].1.chars().map(|c| c as u32).collect(),
        Err(_) => vec![code],
    }
}

/// `_Token`: a run of any characters for `*`, one character of any kind for `?`, or one
/// character of `members` (a literal is a set of one character) or of one of the `ranges`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    star: bool,
    members: Option<Vec<char>>,
    ranges: Vec<(char, char)>,
}

impl Token {
    fn any(star: bool) -> Token {
        Token { star, members: None, ranges: Vec::new() }
    }

    fn literal(c: char) -> Token {
        Token { star: false, members: Some(vec![c]), ranges: Vec::new() }
    }

    /// `_Token.admits`.
    fn admits(&self, character: char) -> bool {
        let Some(members) = &self.members else {
            return true;
        };
        let folded = casefold_char(character);
        if members.iter().any(|&m| casefold_char(m) == folded) {
            return true;
        }
        let code = pystr::ord(character);
        self.ranges.iter().any(|&(lower, upper)| {
            (pystr::ord(lower) <= code && code <= pystr::ord(upper))
                || (casefold_char(lower) <= folded && folded <= casefold_char(upper))
        })
    }
}

/// `_tokens`; `None` where the reference raises `_MalformedPattern`.
fn tokens(pattern: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut escaped = false;
    let mut inside = false;
    let mut opened = false;
    let mut members: Vec<char> = Vec::new();
    let mut ranges: Vec<bool> = Vec::new();
    for character in pattern.chars() {
        if inside {
            if character == ']' && !opened && !escaped {
                inside = false;
                tokens.push(set_token(&members, &ranges)?);
                members.clear();
                ranges.clear();
            } else if character != ESCAPE || escaped {
                members.push(character);
                ranges.push(character == '-' && !escaped);
            }
            opened = false;
        } else if character == '*' && !escaped {
            tokens.push(Token::any(true));
        } else if character == '?' && !escaped {
            tokens.push(Token::any(false));
        } else if character == '[' && !escaped {
            inside = true;
            opened = true;
            members.clear();
            ranges.clear();
        } else if character != ESCAPE || escaped {
            tokens.push(Token::literal(character));
        }
        escaped = character == ESCAPE && !escaped;
    }
    if inside {
        return None;
    }
    if escaped && pattern != "`" {
        tokens.push(Token::literal(ESCAPE));
    }
    Some(tokens)
}

/// `_set_token`; `None` for a reversed range.
fn set_token(members: &[char], ranges: &[bool]) -> Option<Token> {
    let mut singles = Vec::new();
    let mut spans = Vec::new();
    let count = members.len();
    let mut index = 0;
    while index < count {
        if index + 2 < count && ranges[index + 1] {
            let (lower, upper) = (members[index], members[index + 2]);
            if pystr::ord(lower) > pystr::ord(upper) {
                return None;
            }
            spans.push((lower, upper));
            index += 3;
        } else {
            singles.push(members[index]);
            index += 1;
        }
    }
    Some(Token { star: false, members: Some(singles), ranges: spans })
}

/// One compiled character test of the expression (`_token_regex` of a token that is no star).
#[derive(Clone, Debug)]
enum CharTest {
    /// `.` under `DOTALL`.
    Any,
    /// A literal; `ignore` is the compiled form under `IGNORECASE`: `None` for an uncased
    /// literal compared as is, else the lower cases a lowered subject character may have.
    Literal { code: u32, ignore: Option<Vec<u32>> },
    /// A set `[...]`.
    Set(CharSet),
}

#[derive(Clone, Debug)]
struct CharSet {
    /// Whether the subject character is lowered before the test (`IN_UNI_IGNORE`).
    lowered: bool,
    /// The members (lowered and fixed up under `IGNORECASE`) below U+10000, and the ranges of
    /// the BMP part of each range.
    singles: Vec<u32>,
    bmp_ranges: Vec<(u32, u32)>,
    /// Members at or above U+10000 (lowered under `IGNORECASE`).
    wide_singles: Vec<u32>,
    /// Ranges reaching above U+FFFF: under `IGNORECASE` they are `RANGE_UNI_IGNORE`.
    wide_ranges: Vec<(u32, u32)>,
}

impl CharSet {
    fn compile(token: &Token, ignore_case: bool) -> CharSet {
        let mut set = CharSet {
            lowered: false,
            singles: Vec::new(),
            bmp_ranges: Vec::new(),
            wide_singles: Vec::new(),
            wide_ranges: Vec::new(),
        };
        let members = token.members.as_deref().unwrap_or(&[]);
        if !ignore_case {
            for &m in members {
                set.singles.push(pystr::ord(m));
            }
            for &(a, b) in &token.ranges {
                set.bmp_ranges.push((pystr::ord(a), pystr::ord(b)));
            }
            set.singles.sort_unstable();
            set.singles.dedup();
            return set;
        }
        let mut hascased = false;
        for &m in members {
            let lowered = sre_lower(pystr::ord(m));
            if lowered < 0x10000 {
                set.singles.push(lowered);
                set.singles.extend_from_slice(extra_cases(lowered));
                if !hascased && sre_iscased(lowered) {
                    hascased = true;
                }
            } else {
                // The reference lowers a wide literal once more on its way to the tail.
                let lowered = sre_lower(lowered);
                if !hascased && sre_iscased(lowered) {
                    hascased = true;
                }
                set.wide_singles.push(lowered);
            }
        }
        for &(a, b) in &token.ranges {
            let (a, b) = (pystr::ord(a), pystr::ord(b));
            if b < 0x10000 {
                for code in a..=b {
                    let lowered = sre_lower(code);
                    set.singles.push(lowered);
                    set.singles.extend_from_slice(extra_cases(lowered));
                }
                if !hascased {
                    hascased = (a..=b).any(sre_iscased);
                }
            } else {
                for code in a..=b.min(0xFFFF) {
                    let lowered = sre_lower(code);
                    set.singles.push(lowered);
                    set.singles.extend_from_slice(extra_cases(lowered));
                }
                set.wide_ranges.push((a, b));
                hascased = true;
            }
        }
        set.singles.sort_unstable();
        set.singles.dedup();
        set.lowered = hascased;
        set
    }

    fn contains(&self, code: u32, ignore_case: bool) -> bool {
        let ch = if self.lowered { sre_lower(code) } else { code };
        if self.singles.binary_search(&ch).is_ok() {
            return true;
        }
        if self.bmp_ranges.iter().any(|&(a, b)| a <= ch && ch <= b) {
            return true;
        }
        if self.wide_singles.contains(&ch) {
            return true;
        }
        for &(a, b) in &self.wide_ranges {
            if a <= ch && ch <= b {
                return true;
            }
            if ignore_case {
                let upper = sre_upper(ch);
                if a <= upper && upper <= b {
                    return true;
                }
            }
        }
        false
    }
}

impl CharTest {
    fn compile(token: &Token, ignore_case: bool) -> CharTest {
        let Some(members) = &token.members else {
            return CharTest::Any;
        };
        // `_token_regex` writes a lone member as an escaped literal; the parser of `re` also
        // reads a set of one literal as that literal.
        let single = if token.ranges.is_empty() && members.len() == 1 { Some(members[0]) } else { None };
        if let Some(c) = single {
            let code = pystr::ord(c);
            if !ignore_case || !sre_iscased(code) {
                return CharTest::Literal { code, ignore: None };
            }
            let lo = sre_lower(code);
            let mut accepted = vec![lo];
            accepted.extend_from_slice(extra_cases(lo));
            return CharTest::Literal { code, ignore: Some(accepted) };
        }
        CharTest::Set(CharSet::compile(token, ignore_case))
    }

    fn test(&self, c: char, ignore_case: bool) -> bool {
        let code = pystr::ord(c);
        match self {
            CharTest::Any => true,
            CharTest::Literal { code: literal, ignore: None } => code == *literal,
            CharTest::Literal { ignore: Some(accepted), .. } => accepted.contains(&sre_lower(code)),
            CharTest::Set(set) => set.contains(code, ignore_case),
        }
    }
}

/// The compiled form of a wildcard pattern: what [`wildcard_regex`] returns where the reference
/// returns `re.compile(F'^{body}\\Z', flags)`.
#[derive(Clone, Debug)]
pub struct WildcardRegex {
    head: Vec<CharTest>,
    /// The non-empty runs between two stars, each in an atomic group `(?>.*?run)`.
    middle: Vec<Vec<CharTest>>,
    /// The run behind the last star, `None` for a pattern without a star.
    tail: Option<Vec<CharTest>>,
    ignore_case: bool,
}

impl WildcardRegex {
    fn run_at(&self, run: &[CharTest], subject: &[char], at: usize) -> bool {
        at + run.len() <= subject.len()
            && run.iter().zip(&subject[at..]).all(|(test, &c)| test.test(c, self.ignore_case))
    }

    /// `regex.match(name) is not None`.
    pub fn is_match(&self, name: &str) -> bool {
        let subject: Vec<char> = name.chars().collect();
        if !self.run_at(&self.head, &subject, 0) {
            return false;
        }
        let mut position = self.head.len();
        let Some(tail) = &self.tail else {
            return position == subject.len();
        };
        for run in &self.middle {
            let mut found = None;
            let mut at = position;
            while at + run.len() <= subject.len() {
                if self.run_at(run, &subject, at) {
                    found = Some(at);
                    break;
                }
                at += 1;
            }
            match found {
                Some(at) => position = at + run.len(),
                None => return false,
            }
        }
        if subject.len() < position + tail.len() {
            return false;
        }
        self.run_at(tail, &subject, subject.len() - tail.len())
    }

    /// The name of the reference method: `regex.match(name) is not None`.
    pub fn match_(&self, name: &str) -> bool {
        self.is_match(name)
    }
}

/// `wildcard_regex`: the expression 5.1 compiles *pattern* to, matched against a whole name and
/// ignoring case unless *case_sensitive*, or `None` for a pattern 5.1 rejects.
pub fn wildcard_regex(pattern: &str, case_sensitive: bool) -> Option<WildcardRegex> {
    let tokens = tokens(pattern)?;
    let ignore_case = !case_sensitive;
    let mut segments: Vec<Vec<CharTest>> = vec![Vec::new()];
    for token in &tokens {
        if token.star {
            segments.push(Vec::new());
        } else {
            segments.last_mut().unwrap().push(CharTest::compile(token, ignore_case));
        }
    }
    let mut segments = segments.into_iter();
    let head = segments.next().unwrap();
    let mut rest: Vec<Vec<CharTest>> = segments.collect();
    let tail = rest.pop();
    let middle = rest.into_iter().filter(|segment| !segment.is_empty()).collect();
    Some(WildcardRegex { head, middle, tail, ignore_case })
}

/// `is_wildcard_pattern`: whether *text* holds an unescaped `*`, `?`, `[` or `]`.
pub fn is_wildcard_pattern(text: &str) -> bool {
    let mut escaped = false;
    for character in text.chars() {
        if !escaped && matches!(character, '*' | '?' | '[' | ']') {
            return true;
        }
        escaped = character == ESCAPE && !escaped;
    }
    false
}

/// `literal_name`: the one name *text* denotes when it is no pattern, every escape removed, or
/// `None` for a pattern.
pub fn literal_name(text: &str) -> Option<String> {
    if is_wildcard_pattern(text) {
        return None;
    }
    // Without an unescaped `[` there is no set, so the tokens cannot be malformed.
    let tokens = tokens(text).unwrap_or_default();
    Some(tokens.iter().filter_map(|t| t.members.as_ref()).flatten().collect())
}

/// `wildcard_may_end_with`: whether some name *pattern* matches ends in *suffix*, ignoring case.
pub fn wildcard_may_end_with(pattern: &str, suffix: &str) -> bool {
    let Some(tokens) = tokens(pattern) else {
        return false;
    };
    let suffix: Vec<char> = suffix.chars().collect();
    let (mut token_count, mut suffix_count) = (tokens.len(), suffix.len());
    loop {
        if suffix_count == 0 {
            return true;
        }
        if token_count == 0 {
            return false;
        }
        let token = &tokens[token_count - 1];
        if token.star {
            return true;
        }
        if !token.admits(suffix[suffix_count - 1]) {
            return false;
        }
        token_count -= 1;
        suffix_count -= 1;
    }
}
