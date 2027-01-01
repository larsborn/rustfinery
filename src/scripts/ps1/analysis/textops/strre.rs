//! Python's `re` over `str` patterns and subjects, run on [`crate::pyre`].
//!
//! `textops.py` hands patterns of .NET scripts to Python's `re` as `str` objects, where `.`, a
//! class, `\w`, `\d`, `\s`, `\b` and `IGNORECASE` act on code points with Unicode rules. The only
//! regex engine of this crate, `crate::pyre`, is CPython's `_sre` for *bytes*. This module closes
//! the gap without a second engine:
//!
//! 1. [`compile`] parses the pattern exactly as `re._parser` does for a `str` (every error the
//!    reference raises is raised here: [`ReError::Error`] for `re.error`, [`ReError::Overflow`]
//!    for the `OverflowError` of a repeat count, [`ReError::Recursion`] for nesting deeper than
//!    the parser recurses), including the look-behind width check of `re._compiler`.
//! 2. The parsed pattern is rewritten into a bytes pattern over the UTF-8 form of the subject:
//!    every one-character item (literal, class, `.`, `\w`, ...) becomes the set of code points
//!    `_sre` accepts for it under the flags in force (with the case tables of `_sre`,
//!    `data/unicase.rs`, the same ones `patterns.rs` uses), written as an alternation of UTF-8
//!    byte sequences; `\b`/`\B` become look-arounds over the Unicode word set; a look-behind whose
//!    UTF-8 width varies is split into fixed-width alternatives. Two forms are built lazily: one
//!    for ASCII subjects (every set cut down to ASCII, the common case) and one for all others.
//! 3. Spans come back as byte offsets into the UTF-8 subject; text is sliced by them.
//!
//! What the rewrite cannot express is [`ReError::Unsupported`] (the caller refuses rather than
//! answers differently): `\N{name}` (no Unicode name table here), a back reference under Unicode
//! `IGNORECASE` matched over a non-ASCII subject (`_sre` lowers both sides per code point), and a
//! look-behind that needs more than 256 fixed-width alternatives or holds a group while it needs
//! more than one. Group names that are not ASCII are judged by `isalpha`/`isalnum` rather than
//! `str.isidentifier`.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::LazyLock;

use indexmap::IndexMap;

use crate::pyre;
use crate::scripts::base::pystr;

#[allow(dead_code)]
mod unicase {
    include!("../../data/unicase.rs");
}

/// `re.IGNORECASE`.
pub const IGNORECASE: u32 = 2;
/// `re.LOCALE`.
pub const LOCALE: u32 = 4;
/// `re.MULTILINE`.
pub const MULTILINE: u32 = 8;
/// `re.DOTALL`.
pub const DOTALL: u32 = 16;
/// `re.UNICODE`.
pub const UNICODE: u32 = 32;
/// `re.VERBOSE`.
pub const VERBOSE: u32 = 64;
/// `re.DEBUG`.
const DEBUG: u32 = 128;
/// `re.ASCII`.
pub const ASCII: u32 = 256;

const TYPE_FLAGS: u32 = ASCII | LOCALE | UNICODE;
const GLOBAL_FLAGS: u32 = DEBUG;
const MAXREPEAT: u64 = 4_294_967_295;
const MAXCODE: u128 = 4_294_967_295;
const MAXGROUPS: usize = 1_073_741_823;
const MAXWIDTH: u128 = 1 << 64;
/// The depth (two per group) at which the parser of the reference runs out of frames
/// (`RecursionError`) under the recursion limit of 10000 the unit runs with: measured from a
/// shallow stack, 4995 nested groups compile and 4996 do not. A caller deep in the stack fails
/// earlier in the reference; that difference is not modelled.
const NEST_LIMIT: usize = 9990;

/// Why a pattern does not compile or a match cannot be computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReError {
    /// `re.error` (`re.PatternError`).
    Error(String),
    /// `OverflowError`: a repeat count of `MAXREPEAT` or more.
    Overflow,
    /// `RecursionError`: groups nested deeper than the parser of the reference recurses.
    Recursion,
    /// The reference computes an answer that this module cannot (see the module documentation).
    Unsupported(String),
}

fn err<T>(message: impl Into<String>) -> Result<T, ReError> {
    Err(ReError::Error(message.into()))
}

type R<T> = Result<T, ReError>;

// ------------------------------------------------------------------------------------------------
// Case tables and code point sets
// ------------------------------------------------------------------------------------------------

fn lookup(table: &[(u32, u32)], code: u32) -> Option<u32> {
    table.binary_search_by_key(&code, |&(k, _)| k).ok().map(|i| table[i].1)
}

/// `sre_lower_unicode`.
fn lower(code: u32) -> u32 {
    lookup(unicase::SIMPLE_LOWER, code).unwrap_or(code)
}

/// `sre_upper_unicode`.
fn upper(code: u32) -> u32 {
    lookup(unicase::SIMPLE_UPPER, code).unwrap_or(code)
}

/// `_sre.unicode_iscased`.
fn iscased(code: u32) -> bool {
    lower(code) != code || upper(code) != code
}

/// `_sre.ascii_tolower`.
fn ascii_lower(code: u32) -> u32 {
    if (0x41..=0x5A).contains(&code) {
        code + 0x20
    } else {
        code
    }
}

/// `_sre.ascii_iscased`.
fn ascii_iscased(code: u32) -> bool {
    code < 128 && (code as u8).is_ascii_alphabetic()
}

/// `_casefix._EXTRA_CASES.get(code, ())`.
fn fixes(code: u32) -> &'static [u32] {
    match unicase::EXTRA_CASES.binary_search_by_key(&code, |&(k, _)| k) {
        Ok(i) => unicase::EXTRA_CASES[i].1,
        Err(_) => &[],
    }
}

/// A set of code points of Python (`0..=0x10FFFF`, surrogates included) as sorted, disjoint,
/// non-adjacent closed ranges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CodeSet(Vec<(u32, u32)>);

const MAX_CODE: u32 = 0x10FFFF;

impl CodeSet {
    fn empty() -> CodeSet {
        CodeSet(Vec::new())
    }

    fn all() -> CodeSet {
        CodeSet(vec![(0, MAX_CODE)])
    }

    fn from_ranges(mut ranges: Vec<(u32, u32)>) -> CodeSet {
        ranges.retain(|&(a, b)| a <= b);
        ranges.sort_unstable();
        let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (a, b) in ranges {
            if let Some(last) = out.last_mut() {
                if a <= last.1.saturating_add(1) {
                    last.1 = last.1.max(b);
                    continue;
                }
            }
            out.push((a, b));
        }
        CodeSet(out)
    }

    fn point(code: u32) -> CodeSet {
        CodeSet(vec![(code, code)])
    }

    fn points(codes: impl IntoIterator<Item = u32>) -> CodeSet {
        CodeSet::from_ranges(codes.into_iter().map(|c| (c, c)).collect())
    }

    fn range(a: u32, b: u32) -> CodeSet {
        CodeSet::from_ranges(vec![(a, b)])
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn contains(&self, code: u32) -> bool {
        self.0
            .binary_search_by(|&(a, b)| {
                if code < a {
                    std::cmp::Ordering::Greater
                } else if code > b {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    fn union(&self, other: &CodeSet) -> CodeSet {
        let mut ranges = self.0.clone();
        ranges.extend_from_slice(&other.0);
        CodeSet::from_ranges(ranges)
    }

    fn complement(&self) -> CodeSet {
        let mut out = Vec::new();
        let mut next = 0u32;
        for &(a, b) in &self.0 {
            if a > next {
                out.push((next, a - 1));
            }
            next = b.saturating_add(1);
            if b >= MAX_CODE {
                next = MAX_CODE + 1;
            }
        }
        if next <= MAX_CODE {
            out.push((next, MAX_CODE));
        }
        CodeSet(out)
    }

    fn intersect(&self, other: &CodeSet) -> CodeSet {
        let mut out = Vec::new();
        let (mut i, mut j) = (0, 0);
        while i < self.0.len() && j < other.0.len() {
            let (a, b) = self.0[i];
            let (c, d) = other.0[j];
            let lo = a.max(c);
            let hi = b.min(d);
            if lo <= hi {
                out.push((lo, hi));
            }
            if b < d {
                i += 1;
            } else {
                j += 1;
            }
        }
        CodeSet(out)
    }

    fn subtract(&self, other: &CodeSet) -> CodeSet {
        self.intersect(&other.complement())
    }
}

fn keys_of(table: &[(u32, u32)]) -> CodeSet {
    CodeSet::points(table.iter().map(|&(k, _)| k))
}

static LOWER_KEYS: LazyLock<CodeSet> = LazyLock::new(|| keys_of(unicase::SIMPLE_LOWER));
static UPPER_KEYS: LazyLock<CodeSet> = LazyLock::new(|| keys_of(unicase::SIMPLE_UPPER));
static CASED: LazyLock<CodeSet> = LazyLock::new(|| LOWER_KEYS.union(&UPPER_KEYS));

fn predicate_set(test: impl Fn(char) -> bool) -> CodeSet {
    let mut ranges = Vec::new();
    let mut start: Option<u32> = None;
    for code in 0..=MAX_CODE {
        let inside = pystr::chr(code).is_some_and(&test);
        match (inside, start) {
            (true, None) => start = Some(code),
            (false, Some(s)) => {
                ranges.push((s, code - 1));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        ranges.push((s, MAX_CODE));
    }
    CodeSet(ranges)
}

/// `CATEGORY_UNI_DIGIT`: `Py_UNICODE_ISDECIMAL`.
static UNI_DIGIT: LazyLock<CodeSet> = LazyLock::new(|| predicate_set(pystr::is_decimal));
/// `CATEGORY_UNI_SPACE`: `Py_UNICODE_ISSPACE`.
static UNI_SPACE: LazyLock<CodeSet> = LazyLock::new(|| predicate_set(pystr::is_space));
/// `CATEGORY_UNI_WORD`: `Py_UNICODE_ISALNUM` or the underscore.
static UNI_WORD: LazyLock<CodeSet> = LazyLock::new(|| predicate_set(|c| c == '_' || pystr::is_alnum(c)));

/// `{x : lower(x) in q}`.
fn preimage_lower(q: &CodeSet) -> CodeSet {
    let moved = CodeSet::points(unicase::SIMPLE_LOWER.iter().filter(|&&(_, v)| q.contains(v)).map(|&(k, _)| k));
    q.subtract(&LOWER_KEYS).union(&moved)
}

/// `{y : upper(y) in q}`.
fn preimage_upper(q: &CodeSet) -> CodeSet {
    let moved = CodeSet::points(unicase::SIMPLE_UPPER.iter().filter(|&&(_, v)| q.contains(v)).map(|&(k, _)| k));
    q.subtract(&UPPER_KEYS).union(&moved)
}

/// `{x : ascii_lower(x) in q}`.
fn preimage_ascii_lower(q: &CodeSet) -> CodeSet {
    let capitals = CodeSet::range(0x41, 0x5A);
    let moved = CodeSet::points((0x41..=0x5A).filter(|&c| q.contains(c + 0x20)));
    q.subtract(&capitals).union(&moved)
}

/// `{lower(i) for i in range(a, b + 1)}`.
fn lowered_range(a: u32, b: u32) -> CodeSet {
    let span = CodeSet::range(a, b);
    let moved = CodeSet::points(
        unicase::SIMPLE_LOWER.iter().filter(|&&(k, _)| a <= k && k <= b).map(|&(_, v)| v),
    );
    span.subtract(&LOWER_KEYS).union(&moved)
}

// ------------------------------------------------------------------------------------------------
// The parsed pattern
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Digit,
    NotDigit,
    Space,
    NotSpace,
    Word,
    NotWord,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetItem {
    Literal(u32),
    Range(u32, u32),
    Category(Category),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    Beginning,
    End,
    BeginningString,
    EndString,
    Boundary,
    NonBoundary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Repeat {
    Greedy,
    Lazy,
    Possessive,
}

#[derive(Clone, Debug)]
struct Seq {
    nodes: Vec<Node>,
    width: (u128, u128),
}

#[derive(Clone, Debug)]
enum Node {
    Literal(u32),
    NotLiteral(u32),
    Any,
    In(Vec<SetItem>, bool),
    At(At),
    Branch(Vec<Seq>),
    Sub { group: Option<usize>, add: u32, del: u32, body: Seq },
    Atomic(Seq),
    Repeat { min: u64, max: u64, kind: Repeat, body: Seq },
    GroupRef(usize),
    GroupRefExists { group: usize, yes: Seq, no: Option<Seq> },
    Assert { behind: bool, negate: bool, body: Seq },
    Failure,
}

impl Node {
    fn is_repeat(&self) -> bool {
        matches!(self, Node::Repeat { .. })
    }
}

struct State {
    flags: u32,
    groupdict: IndexMap<String, usize>,
    groupwidths: Vec<Option<(u128, u128)>>,
    lookbehindgroups: Option<usize>,
    grouprefpos: IndexMap<usize, usize>,
}

impl State {
    fn groups(&self) -> usize {
        self.groupwidths.len()
    }

    fn opengroup(&mut self, name: Option<&str>) -> R<usize> {
        let gid = self.groups();
        self.groupwidths.push(None);
        if self.groups() > MAXGROUPS {
            return err("too many groups");
        }
        if let Some(name) = name {
            if let Some(ogid) = self.groupdict.get(name) {
                return err(format!("redefinition of group name {:?} as group {}; was group {}", name, gid, ogid));
            }
            self.groupdict.insert(name.to_string(), gid);
        }
        Ok(gid)
    }

    fn checkgroup(&self, gid: usize) -> bool {
        gid < self.groups() && self.groupwidths[gid].is_some()
    }

    fn checklookbehindgroup(&self, gid: usize) -> R<()> {
        if let Some(lookbehind) = self.lookbehindgroups {
            if !self.checkgroup(gid) {
                return err("cannot refer to an open group");
            }
            if gid >= lookbehind {
                return err("cannot refer to group defined in the same lookbehind subpattern");
            }
        }
        Ok(())
    }

    fn width_of(&self, nodes: &[Node]) -> (u128, u128) {
        let mut lo: u128 = 0;
        let mut hi: u128 = 0;
        let cap = |x: u128| x.min(1 << 100);
        for node in nodes {
            match node {
                Node::Branch(items) => {
                    let mut i = MAXWIDTH;
                    let mut j = 0;
                    for item in items {
                        i = i.min(item.width.0);
                        j = j.max(item.width.1);
                    }
                    lo = cap(lo + i);
                    hi = cap(hi + j);
                }
                Node::Atomic(body) | Node::Sub { body, .. } => {
                    lo = cap(lo + body.width.0);
                    hi = cap(hi + body.width.1);
                }
                Node::Repeat { min, max, body, .. } => {
                    let (i, j) = body.width;
                    lo = cap(lo + i * *min as u128);
                    if *max == MAXREPEAT && j != 0 {
                        hi = MAXWIDTH;
                    } else {
                        hi = cap(hi + j * *max as u128);
                    }
                }
                Node::Any | Node::In(..) | Node::Literal(_) | Node::NotLiteral(_) => {
                    lo = cap(lo + 1);
                    hi = cap(hi + 1);
                }
                Node::GroupRef(g) => {
                    let (i, j) = self.groupwidths[*g].unwrap_or((0, 0));
                    lo = cap(lo + i);
                    hi = cap(hi + j);
                }
                Node::GroupRefExists { yes, no, .. } => {
                    let (mut i, mut j) = yes.width;
                    if let Some(no) = no {
                        i = i.min(no.width.0);
                        j = j.max(no.width.1);
                    } else {
                        i = 0;
                    }
                    lo = cap(lo + i);
                    hi = cap(hi + j);
                }
                Node::At(_) | Node::Assert { .. } | Node::Failure => {}
            }
        }
        (lo.min(MAXWIDTH), hi.min(MAXWIDTH))
    }

    fn seq(&self, nodes: Vec<Node>) -> Seq {
        let width = self.width_of(&nodes);
        Seq { nodes, width }
    }
}

/// A token of the tokenizer of the reference: one character, or a backslash and the character
/// behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Tk(char, Option<char>);

impl Tk {
    fn len(self) -> usize {
        if self.1.is_some() {
            2
        } else {
            1
        }
    }

    fn is(self, c: char) -> bool {
        self.1.is_none() && self.0 == c
    }

    fn escape(self) -> Option<char> {
        if self.0 == '\\' {
            self.1
        } else {
            None
        }
    }

    fn text(self) -> String {
        let mut s = String::new();
        s.push(self.0);
        if let Some(c) = self.1 {
            s.push(c);
        }
        s
    }
}

struct Source {
    s: Vec<char>,
    index: usize,
    next: Option<Tk>,
}

impl Source {
    fn new(pattern: &str) -> R<Source> {
        let mut source = Source { s: pattern.chars().collect(), index: 0, next: None };
        source.advance()?;
        Ok(source)
    }

    fn advance(&mut self) -> R<()> {
        let index = self.index;
        if index >= self.s.len() {
            self.next = None;
            return Ok(());
        }
        let c = self.s[index];
        if c == '\\' {
            if index + 1 >= self.s.len() {
                return err("bad escape (end of pattern)");
            }
            self.next = Some(Tk(c, Some(self.s[index + 1])));
            self.index = index + 2;
        } else {
            self.next = Some(Tk(c, None));
            self.index = index + 1;
        }
        Ok(())
    }

    fn next_is(&self, c: char) -> bool {
        self.next.is_some_and(|t| t.is(c))
    }

    fn next_char_in(&self, set: &str) -> bool {
        self.next.is_some_and(|t| t.1.is_none() && set.contains(t.0))
    }

    fn matches(&mut self, c: char) -> R<bool> {
        if self.next_is(c) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn get(&mut self) -> R<Option<Tk>> {
        let this = self.next;
        self.advance()?;
        Ok(this)
    }

    fn getwhile(&mut self, n: usize, set: &str) -> R<String> {
        let mut result = String::new();
        for _ in 0..n {
            if !self.next_char_in(set) {
                break;
            }
            result.push(self.next.unwrap().0);
            self.advance()?;
        }
        Ok(result)
    }

    fn getuntil(&mut self, terminator: char, name: &str) -> R<String> {
        let mut result = String::new();
        loop {
            let c = self.next;
            self.advance()?;
            match c {
                None => {
                    if result.is_empty() {
                        return err(format!("missing {}", name));
                    }
                    return err(format!("missing {}, unterminated name", terminator));
                }
                Some(t) if t.is(terminator) => {
                    if result.is_empty() {
                        return err(format!("missing {}", name));
                    }
                    break;
                }
                Some(t) => result.push_str(&t.text()),
            }
        }
        Ok(result)
    }

    fn tell(&self) -> usize {
        self.index - self.next.map_or(0, Tk::len)
    }

    fn seek(&mut self, index: usize) -> R<()> {
        self.index = index;
        self.advance()
    }
}

const DIGITS: &str = "0123456789";
const OCTDIGITS: &str = "01234567";
const HEXDIGITS: &str = "0123456789abcdefABCDEF";

/// `str.isidentifier`, judged by `isalpha`/`isalnum` beyond ASCII.
fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c == '_' || pystr::is_alpha(c) => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || pystr::is_alnum(c))
}

fn checkgroupname(name: &str) -> R<()> {
    if !is_identifier(name) {
        return err(format!("bad character in group name {:?}", name));
    }
    Ok(())
}

enum Escaped {
    Literal(u32),
    Category(Category),
    At(At),
    GroupRef(usize),
}

fn category_escape(c: char) -> Option<Escaped> {
    Some(match c {
        'A' => Escaped::At(At::BeginningString),
        'b' => Escaped::At(At::Boundary),
        'B' => Escaped::At(At::NonBoundary),
        'd' => Escaped::Category(Category::Digit),
        'D' => Escaped::Category(Category::NotDigit),
        's' => Escaped::Category(Category::Space),
        'S' => Escaped::Category(Category::NotSpace),
        'w' => Escaped::Category(Category::Word),
        'W' => Escaped::Category(Category::NotWord),
        'Z' => Escaped::At(At::EndString),
        _ => return None,
    })
}

fn simple_escape(c: char) -> Option<u32> {
    Some(match c {
        'a' => 7,
        'b' => 8,
        'f' => 12,
        'n' => 10,
        'r' => 13,
        't' => 9,
        'v' => 11,
        '\\' => 0x5C,
        _ => return None,
    })
}

/// The escapes `\x`, `\u`, `\U` and `\N` both escape readers share; `None` for another escape.
fn code_escape(source: &mut Source, c: char) -> R<Option<u32>> {
    let digits = match c {
        'x' => 2,
        'u' => 4,
        'U' => 8,
        'N' => {
            if !source.matches('{')? {
                return err("missing {");
            }
            let name = source.getuntil('}', "character name")?;
            return Err(ReError::Unsupported(format!("named character escape \\N{{{}}}", name)));
        }
        _ => return Ok(None),
    };
    let hex = source.getwhile(digits, HEXDIGITS)?;
    if hex.chars().count() != digits {
        return err(format!("incomplete escape \\{}{}", c, hex));
    }
    let code = u32::from_str_radix(&hex, 16).unwrap();
    if code > MAX_CODE {
        return err(format!("bad escape \\{}{}", c, hex));
    }
    Ok(Some(code))
}

/// `_class_escape`.
fn class_escape(source: &mut Source, c: char) -> R<Escaped> {
    if let Some(code) = simple_escape(c) {
        return Ok(Escaped::Literal(code));
    }
    if let Some(e @ Escaped::Category(_)) = category_escape(c) {
        return Ok(e);
    }
    if let Some(code) = code_escape(source, c)? {
        return Ok(Escaped::Literal(code));
    }
    if OCTDIGITS.contains(c) {
        let more = source.getwhile(2, OCTDIGITS)?;
        let text = format!("{}{}", c, more);
        let code = u32::from_str_radix(&text, 8).unwrap();
        if code > 0o377 {
            return err(format!("octal escape value \\{} outside of range 0-0o377", text));
        }
        return Ok(Escaped::Literal(code));
    }
    if DIGITS.contains(c) || c.is_ascii_alphabetic() {
        return err(format!("bad escape \\{}", c));
    }
    Ok(Escaped::Literal(pystr::ord(c)))
}

/// `_escape`.
fn escape(source: &mut Source, c: char, state: &State) -> R<Escaped> {
    if let Some(e) = category_escape(c) {
        return Ok(e);
    }
    if let Some(code) = simple_escape(c) {
        return Ok(Escaped::Literal(code));
    }
    if let Some(code) = code_escape(source, c)? {
        return Ok(Escaped::Literal(code));
    }
    if c == '0' {
        let more = source.getwhile(2, OCTDIGITS)?;
        return Ok(Escaped::Literal(u32::from_str_radix(&format!("0{}", more), 8).unwrap()));
    }
    if DIGITS.contains(c) {
        let mut text = c.to_string();
        if source.next_char_in(DIGITS) {
            let second = source.get()?.unwrap().0;
            text.push(second);
            if OCTDIGITS.contains(c) && OCTDIGITS.contains(second) && source.next_char_in(OCTDIGITS) {
                text.push(source.get()?.unwrap().0);
                let code = u32::from_str_radix(&text, 8).unwrap();
                if code > 0o377 {
                    return err(format!("octal escape value \\{} outside of range 0-0o377", text));
                }
                return Ok(Escaped::Literal(code));
            }
        }
        let group: usize = text.parse().unwrap();
        if group < state.groups() {
            if !state.checkgroup(group) {
                return err("cannot refer to an open group");
            }
            state.checklookbehindgroup(group)?;
            return Ok(Escaped::GroupRef(group));
        }
        return err(format!("invalid group reference {}", group));
    }
    if c.is_ascii_alphabetic() {
        return err(format!("bad escape \\{}", c));
    }
    Ok(Escaped::Literal(pystr::ord(c)))
}

fn flag_of(c: char) -> Option<u32> {
    Some(match c {
        'i' => IGNORECASE,
        'L' => LOCALE,
        'm' => MULTILINE,
        's' => DOTALL,
        'x' => VERBOSE,
        'a' => ASCII,
        'u' => UNICODE,
        _ => return None,
    })
}

/// `_parse_flags`: `None` for global flags.
fn parse_flags(source: &mut Source, state: &mut State, first: char) -> R<Option<(u32, u32)>> {
    let mut add = 0u32;
    let mut del = 0u32;
    let mut char = Some(Tk(first, None));
    let single = |t: Option<Tk>| t.and_then(|t| if t.1.is_none() { Some(t.0) } else { None });
    if first != '-' {
        loop {
            let c = single(char).unwrap();
            let flag = flag_of(c).unwrap();
            if c == 'L' {
                return err("bad inline flags: cannot use 'L' flag with a str pattern");
            }
            add |= flag;
            if flag & TYPE_FLAGS != 0 && add & TYPE_FLAGS != flag {
                return err("bad inline flags: flags 'a', 'u' and 'L' are incompatible");
            }
            char = source.get()?;
            let Some(t) = char else {
                return err("missing -, : or )");
            };
            if t.1.is_none() && ")-:".contains(t.0) {
                break;
            }
            if t.1.is_some() || flag_of(t.0).is_none() {
                return err("unknown flag or missing -, : or )");
            }
        }
    }
    let c = single(char);
    if c == Some(')') {
        state.flags |= add;
        return Ok(None);
    }
    if add & GLOBAL_FLAGS != 0 {
        return err("bad inline flags: cannot turn on global flag");
    }
    if c == Some('-') {
        char = source.get()?;
        let Some(t) = char else {
            return err("missing flag");
        };
        if t.1.is_some() || flag_of(t.0).is_none() {
            return err("unknown flag or missing flag");
        }
        loop {
            let flag = flag_of(single(char).unwrap()).unwrap();
            if flag & TYPE_FLAGS != 0 {
                return err("bad inline flags: cannot turn off flags 'a', 'u' and 'L'");
            }
            del |= flag;
            char = source.get()?;
            let Some(t) = char else {
                return err("missing :");
            };
            if t.is(':') {
                break;
            }
            if t.1.is_some() || flag_of(t.0).is_none() {
                return err("unknown flag or missing :");
            }
        }
    }
    if del & GLOBAL_FLAGS != 0 {
        return err("bad inline flags: cannot turn off global flag");
    }
    if add & del != 0 {
        return err("bad inline flags: flag turned on and off");
    }
    Ok(Some((add, del)))
}

/// `_parse_sub`.
fn parse_sub(source: &mut Source, state: &mut State, mut verbose: bool, nested: usize) -> R<Seq> {
    if nested > NEST_LIMIT {
        return Err(ReError::Recursion);
    }
    let mut items: Vec<Seq> = Vec::new();
    loop {
        let first = nested == 0 && items.is_empty();
        items.push(parse(source, state, verbose, nested + 1, first)?);
        if !source.matches('|')? {
            break;
        }
        if nested == 0 {
            verbose = state.flags & VERBOSE != 0;
        }
    }
    if items.len() == 1 {
        return Ok(items.pop().unwrap());
    }
    Ok(state.seq(vec![Node::Branch(items)]))
}

/// `_parse`.
fn parse(source: &mut Source, state: &mut State, mut verbose: bool, nested: usize, first: bool) -> R<Seq> {
    let mut sub: Vec<Node> = Vec::new();
    loop {
        let Some(this) = source.next else {
            break;
        };
        if this.is('|') || this.is(')') {
            break;
        }
        source.advance()?;
        if verbose {
            if this.1.is_none() && " \t\n\r\x0b\x0c".contains(this.0) {
                continue;
            }
            if this.is('#') {
                loop {
                    let t = source.get()?;
                    if t.is_none() || t.is_some_and(|t| t.is('\n')) {
                        break;
                    }
                }
                continue;
            }
        }
        if let Some(c) = this.escape() {
            sub.push(match escape(source, c, state)? {
                Escaped::Literal(code) => Node::Literal(code),
                Escaped::Category(cat) => Node::In(vec![SetItem::Category(cat)], false),
                Escaped::At(at) => Node::At(at),
                Escaped::GroupRef(g) => Node::GroupRef(g),
            });
            continue;
        }
        let ch = this.0;
        if !".\\[{()*+?^$|".contains(ch) {
            sub.push(Node::Literal(pystr::ord(ch)));
        } else if ch == '[' {
            sub.push(parse_class(source)?);
        } else if "*+?{".contains(ch) {
            let here = source.tell();
            let (min, max) = match ch {
                '?' => (0, 1),
                '*' => (0, MAXREPEAT),
                '+' => (1, MAXREPEAT),
                _ => {
                    if source.next_is('}') {
                        sub.push(Node::Literal(pystr::ord(ch)));
                        continue;
                    }
                    let mut min = 0u64;
                    let mut max = MAXREPEAT;
                    let mut lo = String::new();
                    let mut hi = String::new();
                    while source.next_char_in(DIGITS) {
                        lo.push(source.get()?.unwrap().0);
                    }
                    if source.matches(',')? {
                        while source.next_char_in(DIGITS) {
                            hi.push(source.get()?.unwrap().0);
                        }
                    } else {
                        hi = lo.clone();
                    }
                    if !source.matches('}')? {
                        sub.push(Node::Literal(pystr::ord(ch)));
                        source.seek(here)?;
                        continue;
                    }
                    if !lo.is_empty() {
                        min = repeat_count(&lo)?;
                    }
                    if !hi.is_empty() {
                        max = repeat_count(&hi)?;
                        if max < min {
                            return err("min repeat greater than max repeat");
                        }
                    }
                    (min, max)
                }
            };
            let item = match sub.last() {
                None | Some(Node::At(_)) => return err("nothing to repeat"),
                Some(node) if node.is_repeat() => return err("multiple repeat"),
                Some(_) => sub.pop().unwrap(),
            };
            let body = match item {
                Node::Sub { group: None, add: 0, del: 0, body } => body,
                other => state.seq(vec![other]),
            };
            let kind = if source.matches('?')? {
                Repeat::Lazy
            } else if source.matches('+')? {
                Repeat::Possessive
            } else {
                Repeat::Greedy
            };
            sub.push(Node::Repeat { min, max, kind, body });
        } else if ch == '.' {
            sub.push(Node::Any);
        } else if ch == '(' {
            let mut capture = true;
            let mut atomic = false;
            let mut name: Option<String> = None;
            let mut add = 0u32;
            let mut del = 0u32;
            if source.matches('?')? {
                let Some(c) = source.get()? else {
                    return err("unexpected end of pattern");
                };
                let cc = if c.1.is_none() { c.0 } else { '\0' };
                if c.1.is_none() && cc == 'P' {
                    if source.matches('<')? {
                        let n = source.getuntil('>', "group name")?;
                        checkgroupname(&n)?;
                        name = Some(n);
                    } else if source.matches('=')? {
                        let n = source.getuntil(')', "group name")?;
                        checkgroupname(&n)?;
                        let Some(&gid) = state.groupdict.get(&n) else {
                            return err(format!("unknown group name {:?}", n));
                        };
                        if !state.checkgroup(gid) {
                            return err("cannot refer to an open group");
                        }
                        state.checklookbehindgroup(gid)?;
                        sub.push(Node::GroupRef(gid));
                        continue;
                    } else {
                        let Some(c) = source.get()? else {
                            return err("unexpected end of pattern");
                        };
                        return err(format!("unknown extension ?P{}", c.text()));
                    }
                } else if c.is(':') {
                    capture = false;
                } else if c.is('#') {
                    loop {
                        if source.next.is_none() {
                            return err("missing ), unterminated comment");
                        }
                        if source.get()?.is_some_and(|t| t.is(')')) {
                            break;
                        }
                    }
                    continue;
                } else if c.1.is_none() && "=!<".contains(cc) {
                    let mut c = c;
                    let mut behind = false;
                    let mut lookbehindgroups = None;
                    if cc == '<' {
                        let Some(next) = source.get()? else {
                            return err("unexpected end of pattern");
                        };
                        if !(next.is('=') || next.is('!')) {
                            return err(format!("unknown extension ?<{}", next.text()));
                        }
                        c = next;
                        behind = true;
                        lookbehindgroups = state.lookbehindgroups;
                        if lookbehindgroups.is_none() {
                            state.lookbehindgroups = Some(state.groups());
                        }
                    }
                    let p = parse_sub(source, state, verbose, nested + 1)?;
                    if behind && lookbehindgroups.is_none() {
                        state.lookbehindgroups = None;
                    }
                    if !source.matches(')')? {
                        return err("missing ), unterminated subpattern");
                    }
                    if c.is('=') {
                        sub.push(Node::Assert { behind, negate: false, body: p });
                    } else if !p.nodes.is_empty() {
                        sub.push(Node::Assert { behind, negate: true, body: p });
                    } else {
                        sub.push(Node::Failure);
                    }
                    continue;
                } else if c.is('(') {
                    let condname = source.getuntil(')', "group name")?;
                    let condgroup;
                    if !(condname.chars().all(|c| c.is_ascii_digit()) && !condname.is_empty()) {
                        checkgroupname(&condname)?;
                        match state.groupdict.get(&condname) {
                            Some(&g) => condgroup = g,
                            None => return err(format!("unknown group name {:?}", condname)),
                        }
                    } else {
                        let value: Option<usize> = condname.parse().ok().filter(|v| *v < MAXGROUPS);
                        match value {
                            Some(0) => return err("bad group number"),
                            None => return err(format!("invalid group reference {}", condname)),
                            Some(v) => {
                                condgroup = v;
                                let at = source.tell() - condname.chars().count() - 1;
                                state.grouprefpos.entry(condgroup).or_insert(at);
                            }
                        }
                    }
                    state.checklookbehindgroup(condgroup)?;
                    let yes = parse(source, state, verbose, nested + 1, false)?;
                    let no = if source.matches('|')? {
                        let no = parse(source, state, verbose, nested + 1, false)?;
                        if source.next_is('|') {
                            return err("conditional backref with more than two branches");
                        }
                        Some(no)
                    } else {
                        None
                    };
                    if !source.matches(')')? {
                        return err("missing ), unterminated subpattern");
                    }
                    sub.push(Node::GroupRefExists { group: condgroup, yes, no });
                    continue;
                } else if c.is('>') {
                    capture = false;
                    atomic = true;
                } else if c.1.is_none() && (flag_of(cc).is_some() || cc == '-') {
                    match parse_flags(source, state, cc)? {
                        None => {
                            if !first || !sub.is_empty() {
                                return err("global flags not at the start of the expression");
                            }
                            verbose = state.flags & VERBOSE != 0;
                            continue;
                        }
                        Some((a, d)) => {
                            add = a;
                            del = d;
                            capture = false;
                        }
                    }
                } else {
                    return err(format!("unknown extension ?{}", c.text()));
                }
            }
            let group = if capture { Some(state.opengroup(name.as_deref())?) } else { None };
            let sub_verbose = (verbose || add & VERBOSE != 0) && del & VERBOSE == 0;
            let p = parse_sub(source, state, sub_verbose, nested + 1)?;
            if !source.matches(')')? {
                return err("missing ), unterminated subpattern");
            }
            if let Some(g) = group {
                state.groupwidths[g] = Some(p.width);
            }
            if atomic {
                sub.push(Node::Atomic(p));
            } else {
                sub.push(Node::Sub { group, add, del, body: p });
            }
        } else if ch == '^' {
            sub.push(Node::At(At::Beginning));
        } else if ch == '$' {
            sub.push(Node::At(At::End));
        } else {
            unreachable!("unsupported special character {:?}", ch);
        }
    }
    // Unpack non-capturing groups.
    let mut unpacked = Vec::with_capacity(sub.len());
    for node in sub {
        match node {
            Node::Sub { group: None, add: 0, del: 0, body } => unpacked.extend(body.nodes),
            other => unpacked.push(other),
        }
    }
    Ok(state.seq(unpacked))
}

fn repeat_count(digits: &str) -> R<u64> {
    if digits.len() > 4300 {
        // `int()` refuses more digits than that with a `ValueError` that escapes the callers of
        // the reference (temp/bugs/scripting-ps1.md, textops-1); refused as `re.error` here.
        return err("the repetition number has too many digits");
    }
    match digits.parse::<u64>() {
        Ok(v) if v < MAXREPEAT => Ok(v),
        _ => Err(ReError::Overflow),
    }
}

/// The `[...]` of `_parse`, after the opening bracket.
fn parse_class(source: &mut Source) -> R<Node> {
    let mut set: Vec<SetItem> = Vec::new();
    let negate = source.matches('^')?;
    loop {
        let Some(this) = source.get()? else {
            return err("unterminated character set");
        };
        if this.is(']') && !set.is_empty() {
            break;
        }
        let code1 = match this.escape() {
            Some(c) => class_escape(source, c)?,
            None => Escaped::Literal(pystr::ord(this.0)),
        };
        if source.matches('-')? {
            let Some(that) = source.get()? else {
                return err("unterminated character set");
            };
            if that.is(']') {
                set.push(item_of(code1));
                set.push(SetItem::Literal(0x2D));
                break;
            }
            let code2 = match that.escape() {
                Some(c) => class_escape(source, c)?,
                None => Escaped::Literal(pystr::ord(that.0)),
            };
            let (Escaped::Literal(lo), Escaped::Literal(hi)) = (code1, code2) else {
                return err(format!("bad character range {}-{}", this.text(), that.text()));
            };
            if hi < lo {
                return err(format!("bad character range {}-{}", this.text(), that.text()));
            }
            set.push(SetItem::Range(lo, hi));
        } else {
            set.push(item_of(code1));
        }
    }
    let mut unique: Vec<SetItem> = Vec::with_capacity(set.len());
    for item in set {
        if !unique.contains(&item) {
            unique.push(item);
        }
    }
    if unique.len() == 1 {
        if let SetItem::Literal(code) = unique[0] {
            return Ok(if negate { Node::NotLiteral(code) } else { Node::Literal(code) });
        }
    }
    Ok(Node::In(unique, negate))
}

fn item_of(escaped: Escaped) -> SetItem {
    match escaped {
        Escaped::Literal(code) => SetItem::Literal(code),
        Escaped::Category(cat) => SetItem::Category(cat),
        _ => unreachable!("a class escape is a literal or a category"),
    }
}

/// The look-behind width check of `_compile`.
fn check_widths(nodes: &[Node]) -> R<()> {
    for node in nodes {
        match node {
            Node::Branch(items) => {
                for item in items {
                    check_widths(&item.nodes)?;
                }
            }
            Node::Sub { body, .. } | Node::Atomic(body) | Node::Repeat { body, .. } => check_widths(&body.nodes)?,
            Node::GroupRefExists { yes, no, .. } => {
                check_widths(&yes.nodes)?;
                if let Some(no) = no {
                    check_widths(&no.nodes)?;
                }
            }
            Node::Assert { behind, body, .. } => {
                if *behind {
                    let (lo, hi) = body.width;
                    if lo > MAXCODE {
                        return err("looks too much behind");
                    }
                    if lo != hi {
                        return err("look-behind requires fixed-width pattern");
                    }
                }
                check_widths(&body.nodes)?;
            }
            _ => {}
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Sets of the items
// ------------------------------------------------------------------------------------------------

fn category_set(cat: Category, flags: u32) -> CodeSet {
    let unicode = flags & UNICODE != 0;
    let (base, negate) = match cat {
        Category::Digit => (0, false),
        Category::NotDigit => (0, true),
        Category::Space => (1, false),
        Category::NotSpace => (1, true),
        Category::Word => (2, false),
        Category::NotWord => (2, true),
    };
    let set = match (base, unicode) {
        (0, true) => UNI_DIGIT.clone(),
        (1, true) => UNI_SPACE.clone(),
        (2, true) => UNI_WORD.clone(),
        (0, false) => CodeSet::range(0x30, 0x39),
        (1, false) => CodeSet::from_ranges(vec![(0x09, 0x0D), (0x20, 0x20)]),
        _ => CodeSet::from_ranges(vec![(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)]),
    };
    if negate {
        set.complement()
    } else {
        set
    }
}

/// The code points a literal matches under *flags*.
fn literal_set(code: u32, flags: u32) -> CodeSet {
    if flags & IGNORECASE == 0 {
        return CodeSet::point(code);
    }
    if flags & UNICODE != 0 {
        if !iscased(code) {
            return CodeSet::point(code);
        }
        let lo = lower(code);
        let mut accepted = vec![lo];
        accepted.extend_from_slice(fixes(lo));
        return preimage_lower(&CodeSet::points(accepted));
    }
    if !ascii_iscased(code) {
        return CodeSet::point(code);
    }
    preimage_ascii_lower(&CodeSet::point(ascii_lower(code)))
}

/// The code points a class matches under *flags* (`_optimize_charset` and the `IN` opcodes).
fn class_set(items: &[SetItem], negate: bool, flags: u32) -> CodeSet {
    let ignore = flags & IGNORECASE != 0;
    let unicode = flags & UNICODE != 0;
    let mut charmap: Vec<(u32, u32)> = Vec::new();
    let mut extra = CodeSet::empty();
    let mut hascased = false;
    for item in items {
        match *item {
            SetItem::Literal(c) => {
                if !ignore {
                    charmap.push((c, c));
                } else if unicode {
                    let lo = lower(c);
                    if lo < 0x10000 {
                        charmap.push((lo, lo));
                        for &k in fixes(lo) {
                            charmap.push((k, k));
                        }
                        hascased |= iscased(lo);
                    } else {
                        let lo = lower(lo);
                        hascased |= iscased(lo);
                        charmap.push((lo, lo));
                    }
                } else {
                    let lo = ascii_lower(c);
                    charmap.push((lo, lo));
                    hascased |= ascii_iscased(lo);
                }
            }
            SetItem::Range(a, b) => {
                if !ignore {
                    charmap.push((a, b));
                    continue;
                }
                let bmp = b.min(0xFFFF);
                if unicode {
                    if a <= bmp {
                        let lowered = lowered_range(a, bmp);
                        for &(k, vs) in unicase::EXTRA_CASES {
                            if lowered.contains(k) {
                                for &v in vs {
                                    charmap.push((v, v));
                                }
                            }
                        }
                        charmap.extend_from_slice(&lowered.0);
                    }
                    if b >= 0x10000 {
                        let span = CodeSet::range(a, b);
                        extra = extra.union(&span).union(&preimage_upper(&span));
                        hascased = true;
                    } else {
                        hascased |= !CodeSet::range(a, b).intersect(&CASED).is_empty();
                    }
                } else {
                    if a <= bmp {
                        let span = CodeSet::range(a, bmp);
                        let capitals = span.intersect(&CodeSet::range(0x41, 0x5A));
                        let lowered = span
                            .subtract(&CodeSet::range(0x41, 0x5A))
                            .union(&CodeSet::from_ranges(capitals.0.iter().map(|&(x, y)| (x + 0x20, y + 0x20)).collect()));
                        charmap.extend_from_slice(&lowered.0);
                    }
                    if b >= 0x10000 {
                        extra = extra.union(&CodeSet::range(a, b));
                        hascased = true;
                    } else {
                        hascased |= (a..=b.min(0x7F)).any(ascii_iscased);
                    }
                }
            }
            SetItem::Category(cat) => extra = extra.union(&category_set(cat, flags)),
        }
    }
    let q = CodeSet::from_ranges(charmap).union(&extra);
    let matched = if ignore && hascased {
        if unicode {
            preimage_lower(&q)
        } else {
            preimage_ascii_lower(&q)
        }
    } else {
        q
    };
    if negate {
        matched.complement()
    } else {
        matched
    }
}

fn any_set(flags: u32) -> CodeSet {
    if flags & DOTALL != 0 {
        CodeSet::all()
    } else {
        CodeSet::all().subtract(&CodeSet::point(0x0A))
    }
}

// ------------------------------------------------------------------------------------------------
// The rewrite into a bytes pattern
// ------------------------------------------------------------------------------------------------

/// The ranges of Rust scalar values a set of Python code points stands for: a lone surrogate is
/// stored at `U+10F800..`, so the private code points there stand for surrogates only.
fn scalar_ranges(set: &CodeSet) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for &(a, b) in &set.0 {
        for (lo, hi, shift) in [(0, 0xD7FF, 0i64), (0xE000, 0x10F7FF, 0), (0xD800, 0xDFFF, 0x10F800 - 0xD800)] {
            let x = a.max(lo);
            let y = b.min(hi);
            if x <= y {
                out.push(((x as i64 + shift) as u32, (y as i64 + shift) as u32));
            }
        }
    }
    CodeSet::from_ranges(out).0
}

fn encode(code: u32) -> Vec<u8> {
    let c = char::from_u32(code).expect("a scalar value");
    let mut buffer = [0u8; 4];
    c.encode_utf8(&mut buffer).as_bytes().to_vec()
}

/// The UTF-8 byte sequences of a range of scalar values, each a list of byte ranges.
fn utf8_sequences(start: u32, end: u32, out: &mut Vec<Vec<(u8, u8)>>) {
    let mut stack = vec![(start, end)];
    'outer: while let Some((s, e)) = stack.pop() {
        for max in [0x7F, 0x7FF, 0xFFFF] {
            if s <= max && max < e {
                stack.push((max + 1, e));
                stack.push((s, max));
                continue 'outer;
            }
        }
        if e <= 0x7F {
            out.push(vec![(s as u8, e as u8)]);
            continue;
        }
        for i in 1..4 {
            let m: u32 = (1 << (6 * i)) - 1;
            if s & !m != e & !m {
                if s & m != 0 {
                    stack.push(((s | m) + 1, e));
                    stack.push((s, s | m));
                    continue 'outer;
                }
                if e & m != m {
                    stack.push((e & !m, e));
                    stack.push((s, (e & !m) - 1));
                    continue 'outer;
                }
            }
        }
        let a = encode(s);
        let b = encode(e);
        out.push(a.into_iter().zip(b).collect());
    }
}

fn push_byte(out: &mut Vec<u8>, byte: u8) {
    if byte.is_ascii_alphanumeric() {
        out.push(byte);
    } else {
        out.extend_from_slice(format!("\\x{:02x}", byte).as_bytes());
    }
}

fn push_byte_class(out: &mut Vec<u8>, ranges: &[(u8, u8)]) {
    if ranges.len() == 1 && ranges[0].0 == ranges[0].1 {
        push_byte(out, ranges[0].0);
        return;
    }
    out.push(b'[');
    for &(a, b) in ranges {
        push_byte(out, a);
        if b != a {
            out.push(b'-');
            push_byte(out, b);
        }
    }
    out.push(b']');
}

const NEVER: &[u8] = b"[^\\x00-\\xff]";

/// The bytes pattern matching one character of *set*; for an ASCII subject only the ASCII part.
fn emit_set(set: &CodeSet, ascii_subject: bool, out: &mut Vec<u8>) {
    let ranges = if ascii_subject {
        set.intersect(&CodeSet::range(0, 0x7F)).0
    } else {
        scalar_ranges(set)
    };
    let mut ascii: Vec<(u8, u8)> = Vec::new();
    let mut sequences: Vec<Vec<(u8, u8)>> = Vec::new();
    for &(a, b) in &ranges {
        if a <= 0x7F {
            ascii.push((a as u8, b.min(0x7F) as u8));
        }
        if b >= 0x80 {
            utf8_sequences(a.max(0x80), b, &mut sequences);
        }
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if !ascii.is_empty() {
        let mut part = Vec::new();
        push_byte_class(&mut part, &ascii);
        parts.push(part);
    }
    // Sequences that differ only in their last byte range share a prefix: merge them.
    sequences.sort();
    let mut merged: Vec<(Vec<(u8, u8)>, Vec<(u8, u8)>)> = Vec::new();
    for sequence in sequences {
        let (head, last) = sequence.split_at(sequence.len() - 1);
        match merged.last_mut() {
            Some((h, tails)) if h.as_slice() == head => tails.push(last[0]),
            _ => merged.push((head.to_vec(), vec![last[0]])),
        }
    }
    for (head, tails) in merged {
        let mut part = Vec::new();
        for range in head {
            push_byte_class(&mut part, &[range]);
        }
        push_byte_class(&mut part, &tails);
        parts.push(part);
    }
    match parts.len() {
        0 => out.extend_from_slice(NEVER),
        1 => {
            out.extend_from_slice(b"(?:");
            out.extend_from_slice(&parts[0]);
            out.push(b')');
        }
        _ => {
            out.extend_from_slice(b"(?:");
            for (k, part) in parts.iter().enumerate() {
                if k > 0 {
                    out.push(b'|');
                }
                out.extend_from_slice(part);
            }
            out.push(b')');
        }
    }
}

/// The set of one-character item, if *node* is one.
fn unit_set(node: &Node, flags: u32) -> Option<CodeSet> {
    Some(match node {
        Node::Literal(c) => literal_set(*c, flags),
        Node::NotLiteral(c) => literal_set(*c, flags).complement(),
        Node::Any => any_set(flags),
        Node::In(items, negate) => class_set(items, *negate, flags),
        _ => return None,
    })
}

fn combine_flags(flags: u32, add: u32, del: u32) -> u32 {
    let flags = if add & TYPE_FLAGS != 0 { flags & !TYPE_FLAGS } else { flags };
    (flags | add) & !del
}

const ALTERNATIVE_LIMIT: usize = 256;

struct Emitter {
    ascii_subject: bool,
}

impl Emitter {
    fn seq(&self, nodes: &[Node], flags: u32, out: &mut Vec<u8>) -> R<()> {
        for node in nodes {
            self.node(node, flags, out)?;
        }
        Ok(())
    }

    fn word_lookbehinds(&self, negate: bool) -> Vec<u8> {
        // One fixed-width look-behind per UTF-8 length of a word character.
        let word = scalar_ranges(&UNI_WORD);
        let mut out = Vec::new();
        let mut alternatives = Vec::new();
        for (lo, hi) in [(0u32, 0x7Fu32), (0x80, 0x7FF), (0x800, 0xFFFF), (0x10000, 0x10FFFF)] {
            let part = CodeSet(word.clone()).intersect(&CodeSet::range(lo, hi));
            if part.is_empty() {
                continue;
            }
            let mut body = Vec::new();
            emit_scalar_set(&part, &mut body);
            alternatives.push(body);
        }
        if negate {
            for body in alternatives {
                out.extend_from_slice(b"(?<!");
                out.extend_from_slice(&body);
                out.push(b')');
            }
        } else {
            out.extend_from_slice(b"(?:");
            for (k, body) in alternatives.into_iter().enumerate() {
                if k > 0 {
                    out.push(b'|');
                }
                out.extend_from_slice(b"(?<=");
                out.extend_from_slice(&body);
                out.push(b')');
            }
            out.push(b')');
        }
        out
    }

    fn node(&self, node: &Node, flags: u32, out: &mut Vec<u8>) -> R<()> {
        if let Some(set) = unit_set(node, flags) {
            emit_set(&set, self.ascii_subject, out);
            return Ok(());
        }
        match node {
            Node::At(at) => {
                let multiline = flags & MULTILINE != 0;
                match at {
                    At::Beginning => out.extend_from_slice(if multiline { b"(?m:^)" } else { b"^" }),
                    At::End => out.extend_from_slice(if multiline { b"(?m:$)" } else { b"$" }),
                    At::BeginningString => out.extend_from_slice(b"\\A"),
                    At::EndString => out.extend_from_slice(b"\\Z"),
                    At::Boundary | At::NonBoundary => {
                        let boundary = *at == At::Boundary;
                        if self.ascii_subject || flags & UNICODE == 0 {
                            out.extend_from_slice(if boundary { b"\\b" } else { b"\\B" });
                        } else {
                            let mut word = Vec::new();
                            emit_set(&UNI_WORD, false, &mut word);
                            let before = self.word_lookbehinds(false);
                            let not_before = self.word_lookbehinds(true);
                            out.extend_from_slice(b"(?:");
                            out.extend_from_slice(&before);
                            if boundary {
                                out.extend_from_slice(b"(?!");
                            } else {
                                out.extend_from_slice(b"(?=");
                            }
                            out.extend_from_slice(&word);
                            out.extend_from_slice(b")|");
                            out.extend_from_slice(&not_before);
                            if boundary {
                                out.extend_from_slice(b"(?=");
                            } else {
                                out.extend_from_slice(b"(?!");
                            }
                            out.extend_from_slice(&word);
                            out.extend_from_slice(b"))");
                        }
                    }
                }
            }
            Node::Branch(items) => {
                out.extend_from_slice(b"(?:");
                for (k, item) in items.iter().enumerate() {
                    if k > 0 {
                        out.push(b'|');
                    }
                    self.seq(&item.nodes, flags, out)?;
                }
                out.push(b')');
            }
            Node::Sub { group, add, del, body } => {
                let inner = combine_flags(flags, *add, *del);
                out.extend_from_slice(if group.is_some() { b"(" } else { b"(?:" });
                self.seq(&body.nodes, inner, out)?;
                out.push(b')');
            }
            Node::Atomic(body) => {
                out.extend_from_slice(b"(?>");
                self.seq(&body.nodes, flags, out)?;
                out.push(b')');
            }
            Node::Repeat { min, max, kind, body } => {
                out.extend_from_slice(b"(?:");
                self.seq(&body.nodes, flags, out)?;
                out.push(b')');
                if *max == MAXREPEAT {
                    out.extend_from_slice(format!("{{{},}}", min).as_bytes());
                } else {
                    out.extend_from_slice(format!("{{{},{}}}", min, max).as_bytes());
                }
                match kind {
                    Repeat::Greedy => {}
                    Repeat::Lazy => out.push(b'?'),
                    Repeat::Possessive => out.push(b'+'),
                }
            }
            Node::GroupRef(g) => {
                if flags & IGNORECASE != 0 {
                    // `pyre` folds ASCII only; `StrRegex::engine` refuses a subject with a cased
                    // character beyond ASCII where `_sre` would lower both sides per code point.
                    out.extend_from_slice(format!("(?i:\\{})", g).as_bytes());
                } else {
                    out.extend_from_slice(format!("(?:\\{})", g).as_bytes());
                }
            }
            Node::GroupRefExists { group, yes, no } => {
                out.extend_from_slice(format!("(?({})", group).as_bytes());
                self.seq(&yes.nodes, flags, out)?;
                if let Some(no) = no {
                    out.push(b'|');
                    self.seq(&no.nodes, flags, out)?;
                }
                out.push(b')');
            }
            Node::Assert { behind, negate, body } => {
                if !*behind {
                    out.extend_from_slice(if *negate { b"(?!" } else { b"(?=" });
                    self.seq(&body.nodes, flags, out)?;
                    out.push(b')');
                } else if self.ascii_subject {
                    out.extend_from_slice(if *negate { b"(?<!" } else { b"(?<=" });
                    self.seq(&body.nodes, flags, out)?;
                    out.push(b')');
                } else {
                    let alternatives = self.expand(&body.nodes, flags)?;
                    if alternatives.len() > 1 && holds_a_group(&body.nodes) {
                        return Err(ReError::Unsupported("a look-behind of varying width holding a group".into()));
                    }
                    if *negate {
                        for alternative in alternatives {
                            out.extend_from_slice(b"(?<!");
                            out.extend_from_slice(&alternative);
                            out.push(b')');
                        }
                    } else if alternatives.len() == 1 {
                        out.extend_from_slice(b"(?<=");
                        out.extend_from_slice(&alternatives[0]);
                        out.push(b')');
                    } else {
                        out.extend_from_slice(b"(?:");
                        for (k, alternative) in alternatives.into_iter().enumerate() {
                            if k > 0 {
                                out.push(b'|');
                            }
                            out.extend_from_slice(b"(?<=");
                            out.extend_from_slice(&alternative);
                            out.push(b')');
                        }
                        out.push(b')');
                    }
                }
            }
            Node::Failure => out.extend_from_slice(b"(?!)"),
            _ => unreachable!(),
        }
        Ok(())
    }

    fn single(&self, node: &Node, flags: u32) -> R<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        self.node(node, flags, &mut out)?;
        Ok(vec![out])
    }

    /// The fixed-width alternatives of a look-behind body over a non-ASCII subject.
    fn expand(&self, nodes: &[Node], flags: u32) -> R<Vec<Vec<u8>>> {
        let mut result: Vec<Vec<u8>> = vec![Vec::new()];
        for node in nodes {
            let options = self.expand_node(node, flags)?;
            if result.len() * options.len() > ALTERNATIVE_LIMIT {
                return Err(ReError::Unsupported("a look-behind with too many widths".into()));
            }
            let mut next = Vec::with_capacity(result.len() * options.len());
            for head in &result {
                for option in &options {
                    let mut joined = head.clone();
                    joined.extend_from_slice(option);
                    next.push(joined);
                }
            }
            result = next;
        }
        Ok(result)
    }

    fn expand_node(&self, node: &Node, flags: u32) -> R<Vec<Vec<u8>>> {
        if let Some(set) = unit_set(node, flags) {
            let scalars = CodeSet(scalar_ranges(&set));
            let mut options = Vec::new();
            for (lo, hi) in [(0u32, 0x7Fu32), (0x80, 0x7FF), (0x800, 0xFFFF), (0x10000, 0x10FFFF)] {
                let part = scalars.intersect(&CodeSet::range(lo, hi));
                if !part.is_empty() {
                    let mut body = Vec::new();
                    emit_scalar_set(&part, &mut body);
                    options.push(body);
                }
            }
            if options.is_empty() {
                options.push(NEVER.to_vec());
            }
            return Ok(options);
        }
        match node {
            Node::Branch(items) => {
                let mut options = Vec::new();
                for item in items {
                    options.extend(self.expand(&item.nodes, flags)?);
                }
                Ok(options)
            }
            Node::Sub { group, add, del, body } => {
                let inner = combine_flags(flags, *add, *del);
                let options = self.expand(&body.nodes, inner)?;
                let open: &[u8] = if group.is_some() { b"(" } else { b"(?:" };
                Ok(options.into_iter().map(|o| [open, &o, b")"].concat()).collect())
            }
            Node::Atomic(body) => {
                let options = self.expand(&body.nodes, flags)?;
                Ok(options.into_iter().map(|o| [b"(?>", o.as_slice(), b")"].concat()).collect())
            }
            Node::Repeat { min, max, body, .. } if min == max && body.width.1 != 0 && *min <= 64 => {
                let copies: Vec<Node> = (0..*min).map(|_| Node::Sub { group: None, add: 0, del: 0, body: body.clone() }).collect();
                self.expand(&copies, flags)
            }
            other => self.single(other, flags),
        }
    }
}

/// A set of scalar values already in Rust's space, written as a bytes pattern.
fn emit_scalar_set(set: &CodeSet, out: &mut Vec<u8>) {
    // Undo the surrogate shift so that `emit_set` can redo it.
    let mut python = Vec::new();
    for &(a, b) in &set.0 {
        if a >= 0x10F800 {
            python.push((a - 0x10F800 + 0xD800, b - 0x10F800 + 0xD800));
        } else {
            python.push((a, b));
        }
    }
    emit_set(&CodeSet::from_ranges(python), false, out);
}

/// Whether a back reference (or a conditional on a group) stands under Unicode `IGNORECASE`.
fn folds_a_reference(nodes: &[Node], flags: u32) -> bool {
    let folded = flags & IGNORECASE != 0 && flags & UNICODE != 0;
    nodes.iter().any(|node| match node {
        Node::GroupRef(_) => folded,
        Node::Sub { add, del, body, .. } => folds_a_reference(&body.nodes, combine_flags(flags, *add, *del)),
        Node::Atomic(body) | Node::Repeat { body, .. } | Node::Assert { body, .. } => folds_a_reference(&body.nodes, flags),
        Node::Branch(items) => items.iter().any(|i| folds_a_reference(&i.nodes, flags)),
        Node::GroupRefExists { yes, no, .. } => {
            folds_a_reference(&yes.nodes, flags) || no.as_ref().is_some_and(|n| folds_a_reference(&n.nodes, flags))
        }
        _ => false,
    })
}

fn holds_a_group(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| match node {
        Node::Sub { group: Some(_), .. } => true,
        Node::Sub { body, .. } | Node::Atomic(body) | Node::Repeat { body, .. } | Node::Assert { body, .. } => holds_a_group(&body.nodes),
        Node::Branch(items) => items.iter().any(|i| holds_a_group(&i.nodes)),
        Node::GroupRefExists { yes, no, .. } => holds_a_group(&yes.nodes) || no.as_ref().is_some_and(|n| holds_a_group(&n.nodes)),
        _ => false,
    })
}

// ------------------------------------------------------------------------------------------------
// Compiled patterns and matches
// ------------------------------------------------------------------------------------------------

/// A compiled `str` pattern: `re.compile(pattern, flags)`.
pub struct StrRegex {
    pattern: String,
    seq: Seq,
    flags: u32,
    groups: usize,
    groupindex: IndexMap<String, usize>,
    deep: bool,
    /// Whether a back reference stands under Unicode `IGNORECASE`.
    folded_reference: bool,
    ascii: OnceCell<R<pyre::Regex>>,
    full: OnceCell<R<pyre::Regex>>,
}

impl std::fmt::Debug for StrRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StrRegex({:?}, {})", self.pattern, self.flags)
    }
}

fn with_stack<T: Send>(deep: bool, work: impl FnOnce() -> T + Send) -> T {
    if !deep {
        return work();
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(512 << 20)
            .spawn_scoped(scope, work)
            .expect("cannot spawn a thread for a deeply nested pattern")
            .join()
            .expect("the pattern thread panicked")
    })
}

fn compile_uncached(pattern: &str, flags: u32) -> R<StrRegex> {
    let deep = pattern.chars().filter(|&c| c == '(').count() > 48;
    let parsed = with_stack(deep, || -> R<(Seq, u32, usize, IndexMap<String, usize>)> {
        let mut source = Source::new(pattern)?;
        let mut state = State {
            flags,
            groupdict: IndexMap::new(),
            groupwidths: vec![None],
            lookbehindgroups: None,
            grouprefpos: IndexMap::new(),
        };
        let seq = parse_sub(&mut source, &mut state, flags & VERBOSE != 0, 0)?;
        let mut final_flags = state.flags;
        if final_flags & ASCII == 0 {
            final_flags |= UNICODE;
        }
        if source.next.is_some() {
            return err("unbalanced parenthesis");
        }
        for (&g, _) in &state.grouprefpos {
            if g >= state.groups() {
                return err(format!("invalid group reference {}", g));
            }
        }
        check_widths(&seq.nodes)?;
        Ok((seq, final_flags, state.groups() - 1, state.groupdict))
    })?;
    let (seq, flags, groups, groupindex) = parsed;
    let folded_reference = folds_a_reference(&seq.nodes, flags);
    Ok(StrRegex {
        pattern: pattern.to_string(),
        seq,
        flags,
        groups,
        groupindex,
        deep,
        folded_reference,
        ascii: OnceCell::new(),
        full: OnceCell::new(),
    })
}

thread_local! {
    static CACHE: RefCell<HashMap<(String, u32), Rc<StrRegex>>> = RefCell::new(HashMap::new());
}

/// `re.compile(pattern, flags)` for a `str` pattern, with the cache `re` keeps.
pub fn compile(pattern: &str, flags: u32) -> R<Rc<StrRegex>> {
    let key = (pattern.to_string(), flags);
    if let Some(hit) = CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return Ok(hit);
    }
    let compiled = Rc::new(compile_uncached(pattern, flags)?);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert(key, compiled.clone());
    });
    Ok(compiled)
}

/// `re.escape(pattern)` for a `str`.
pub fn escape_text(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    for c in pattern.chars() {
        if "()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

impl StrRegex {
    /// `pattern.groups`.
    pub fn groups(&self) -> usize {
        self.groups
    }

    /// `pattern.groupindex`.
    pub fn groupindex(&self) -> &IndexMap<String, usize> {
        &self.groupindex
    }

    /// `pattern.pattern`.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    fn build(&self, ascii_subject: bool) -> R<pyre::Regex> {
        let deep = self.deep;
        let seq = &self.seq;
        let flags = self.flags;
        let bytes = with_stack(deep, move || -> R<Vec<u8>> {
            let emitter = Emitter { ascii_subject };
            let mut out = Vec::new();
            if !ascii_subject {
                out.extend_from_slice(b"(?![\\x80-\\xbf])");
            }
            out.extend_from_slice(b"(?:");
            emitter.seq(&seq.nodes, flags, &mut out)?;
            out.push(b')');
            Ok(out)
        })?;
        let regex = pyre::Regex::new(&bytes, pyre::Flags::NONE)
            .map_err(|e| ReError::Unsupported(format!("the rewritten pattern does not compile: {}", e)))?;
        debug_assert_eq!(regex.groups(), self.groups);
        Ok(regex)
    }

    fn engine(&self, text: &str) -> R<&pyre::Regex> {
        let ascii_subject = text.is_ascii();
        if !ascii_subject && self.folded_reference && text.chars().any(|c| !c.is_ascii() && iscased(pystr::ord(c))) {
            return Err(ReError::Unsupported("a back reference ignoring case over a cased character beyond ASCII".into()));
        }
        let cell = if ascii_subject { &self.ascii } else { &self.full };
        cell.get_or_init(|| self.build(ascii_subject)).as_ref().map_err(Clone::clone)
    }

    fn wrap<'s>(&self, text: &'s str, m: &pyre::Match) -> StrMatch<'s> {
        let spans = (0..=self.groups).map(|g| m.span(g)).collect();
        StrMatch { text, spans, groups: self.groups }
    }

    /// `pattern.search(text)`.
    pub fn search<'s>(&self, text: &'s str) -> R<Option<StrMatch<'s>>> {
        let engine = self.engine(text)?;
        Ok(engine.search(text.as_bytes(), 0, usize::MAX).map(|m| self.wrap(text, &m)))
    }

    /// `pattern.match(text)`.
    pub fn match_<'s>(&self, text: &'s str) -> R<Option<StrMatch<'s>>> {
        let engine = self.engine(text)?;
        Ok(engine.match_at(text.as_bytes(), 0, usize::MAX).map(|m| self.wrap(text, &m)))
    }

    /// `pattern.fullmatch(text)`.
    pub fn fullmatch<'s>(&self, text: &'s str) -> R<Option<StrMatch<'s>>> {
        let engine = self.engine(text)?;
        Ok(engine.fullmatch(text.as_bytes(), 0, usize::MAX).map(|m| self.wrap(text, &m)))
    }

    /// `list(pattern.finditer(text))`.
    pub fn find_iter<'s>(&self, text: &'s str) -> R<Vec<StrMatch<'s>>> {
        let engine = self.engine(text)?;
        Ok(engine.find_iter(text.as_bytes(), 0, usize::MAX).map(|m| self.wrap(text, &m)).collect())
    }

    /// `pattern.split(text, maxsplit)`: `None` for a group that took no part in a match.
    pub fn split(&self, text: &str, maxsplit: usize) -> R<Vec<Option<String>>> {
        let engine = self.engine(text)?;
        Ok(engine
            .split(text.as_bytes(), maxsplit)
            .into_iter()
            .map(|part| part.map(|bytes| std::str::from_utf8(bytes).expect("spans fall on characters").to_string()))
            .collect())
    }

    /// `pattern.sub(function, text)`, where the function may fail with an `E` that stops the
    /// substitution and is handed back.
    pub fn sub_with<E>(&self, text: &str, mut repl: impl FnMut(&StrMatch) -> Result<String, E>) -> R<Result<String, E>> {
        let engine = self.engine(text)?;
        let mut failure: Option<E> = None;
        let result = engine.sub_with(text.as_bytes(), 0, |m| {
            let wrapped = self.wrap(text, m);
            match repl(&wrapped) {
                Ok(piece) => Ok(piece.into_bytes()),
                Err(e) => {
                    failure = Some(e);
                    Err(crate::error::Error::Value("substitution stopped".into()))
                }
            }
        });
        if let Some(e) = failure {
            return Ok(Err(e));
        }
        let bytes = result.map_err(|e| ReError::Unsupported(e.to_string()))?;
        Ok(Ok(String::from_utf8(bytes).expect("substitution of whole characters")))
    }
}

/// A match: `re.Match` with spans in bytes of the UTF-8 subject.
#[derive(Clone, Debug)]
pub struct StrMatch<'s> {
    text: &'s str,
    spans: Vec<Option<(usize, usize)>>,
    groups: usize,
}

impl<'s> StrMatch<'s> {
    /// `match.group(index)`; `None` for a group that took no part (or does not exist).
    pub fn group(&self, index: usize) -> Option<&'s str> {
        let (a, b) = (*self.spans.get(index)?)?;
        Some(&self.text[a..b])
    }

    /// Whether `index` names a group (`match.group(index)` would not raise `IndexError`).
    pub fn has_group(&self, index: usize) -> bool {
        index <= self.groups
    }

    /// `match.re.groups`.
    pub fn groups(&self) -> usize {
        self.groups
    }

    /// The byte offset where the match starts.
    pub fn start(&self) -> usize {
        self.spans[0].unwrap().0
    }

    /// The byte offset where the match ends.
    pub fn end(&self) -> usize {
        self.spans[0].unwrap().1
    }

    /// `match.group(0)`.
    pub fn whole(&self) -> &'s str {
        self.group(0).unwrap()
    }

    /// The subject.
    pub fn text(&self) -> &'s str {
        self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub_all(pattern: &str, flags: u32, repl: &str, text: &str) -> String {
        let regex = compile(pattern, flags).unwrap_or_else(|e| panic!("{:?}", e));
        regex.sub_with::<()>(text, |_| Ok(repl.to_string())).unwrap().unwrap()
    }

    #[test]
    fn basics() {
        assert_eq!(sub_all("a", 0, "x", "banana"), "bxnxnx");
        assert_eq!(sub_all(".", 0, "x", "héllo"), "xxxxx");
        assert_eq!(sub_all("K", IGNORECASE, "x", "k\u{212A}K"), "xxx");
        assert_eq!(sub_all("\\w+", 0, "x", "héllo wörld"), "x x");
        assert_eq!(sub_all("\\bw", 0, "x", "éw w"), "éw x");
        assert_eq!(sub_all("(?<=é)l", 0, "x", "élal"), "éxal");
        assert_eq!(sub_all("(?<=.)l", 0, "x", "élal"), "éxax");
        assert_eq!(sub_all("[^a]", 0, "x", "aéa"), "axa");
        assert_eq!(sub_all("", 0, "-", "é"), "-é-");
        assert!(matches!(compile("(", 0), Err(ReError::Error(_))));
        assert!(matches!(compile("a{4294967295}", 0), Err(ReError::Overflow)));
        assert!(matches!(compile("(?<=a|bc)", 0), Err(ReError::Error(_))));
        // Nested non-capturing groups are unpacked; nested captures beyond what `pyre` nests
        // (495 levels) are unsupported.
        let deep = |n: usize| format!("{}a{}", "(?:".repeat(n), ")".repeat(n));
        assert!(matches!(compile(&format!("{}a{}", "(".repeat(600), ")".repeat(600)), 0).unwrap().search("a"), Err(ReError::Unsupported(_))));
        assert_eq!(sub_all(&deep(4995), 0, "x", "bab"), "bxb");
        assert!(matches!(compile(&deep(4996), 0), Err(ReError::Recursion)));
    }
}
