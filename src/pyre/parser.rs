//! The parser: a port of CPython's `re._parser` for bytes patterns.
//!
//! The intermediate form mirrors the one of CPython, including the rewrites that the parser
//! performs (unpacking of non-capturing groups, factoring of common prefixes of alternatives,
//! turning alternations of single characters into sets). These rewrites decide which matching
//! operator the compiler selects, and the operators differ in how they treat capture groups
//! when backtracking, so they have to be reproduced faithfully.

use std::collections::HashSet;

use indexmap::IndexMap;

use crate::error::{Error, Result};

pub(crate) const FLAG_IGNORECASE: u32 = 2;
pub(crate) const FLAG_LOCALE: u32 = 4;
pub(crate) const FLAG_MULTILINE: u32 = 8;
pub(crate) const FLAG_DOTALL: u32 = 16;
pub(crate) const FLAG_UNICODE: u32 = 32;
pub(crate) const FLAG_VERBOSE: u32 = 64;
pub(crate) const FLAG_ASCII: u32 = 256;
pub(crate) const TYPE_FLAGS_MASK: u32 = FLAG_ASCII | FLAG_LOCALE | FLAG_UNICODE;
const TYPE_FLAGS: u32 = TYPE_FLAGS_MASK;

pub(crate) const MAXREPEAT: u32 = u32::MAX;
const MAXGROUPS: u64 = 1073741823;
/// The maximal width that `getwidth` reports; larger than any repeat count times any length.
pub(crate) const MAXWIDTH: u128 = 1 << 64;
/// Groups can be nested this deep; CPython fails with a `RecursionError` beyond this depth
/// when `re.compile` is called from the top level of a script.
const MAXNESTING: u32 = 495;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Category {
    Digit,
    NotDigit,
    Space,
    NotSpace,
    Word,
    NotWord,
}

impl Category {
    pub(crate) fn matches(self, b: u8) -> bool {
        match self {
            Category::Digit => b.is_ascii_digit(),
            Category::NotDigit => !b.is_ascii_digit(),
            Category::Space => is_space(b),
            Category::NotSpace => !is_space(b),
            Category::Word => is_word(b),
            Category::NotWord => !is_word(b),
        }
    }
}

pub(crate) fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

pub(crate) fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SetItem {
    Negate,
    Literal(u8),
    Range(u8, u8),
    Category(Category),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum At {
    Beginning,
    BeginningLine,
    BeginningString,
    Boundary,
    NonBoundary,
    End,
    EndLine,
    EndString,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RepeatKind {
    Max,
    Min,
    Possessive,
}

#[derive(Clone, Debug)]
pub(crate) enum Node {
    Literal(u8),
    NotLiteral(u8),
    Any,
    In(Vec<SetItem>),
    At(At),
    Branch(Vec<Vec<Node>>),
    Repeat { kind: RepeatKind, min: u32, max: u32, item: Vec<Node> },
    Subpattern { group: Option<u32>, add_flags: u32, del_flags: u32, p: Vec<Node> },
    Atomic(Vec<Node>),
    Assert { behind: bool, p: Vec<Node> },
    AssertNot { behind: bool, p: Vec<Node> },
    Failure,
    GroupRef(u32),
    GroupRefExists { group: u32, yes: Vec<Node>, no: Option<Vec<Node>> },
}

/// Equality of two items in the sense of the Python parser, where items are tuples: items
/// that contain a subpattern object compare by identity and are therefore never equal.
fn item_eq(a: &Node, b: &Node) -> bool {
    match (a, b) {
        (Node::Literal(x), Node::Literal(y)) => x == y,
        (Node::NotLiteral(x), Node::NotLiteral(y)) => x == y,
        (Node::Any, Node::Any) => true,
        (Node::In(x), Node::In(y)) => x == y,
        (Node::At(x), Node::At(y)) => x == y,
        (Node::GroupRef(x), Node::GroupRef(y)) => x == y,
        (Node::Failure, Node::Failure) => true,
        _ => false,
    }
}

/// The minimal and maximal width of a sequence, as computed by `SubPattern.getwidth`.
pub(crate) fn getwidth(nodes: &[Node], groupwidths: &[Option<(u128, u128)>]) -> (u128, u128) {
    let mut lo: u128 = 0;
    let mut hi: u128 = 0;
    for node in nodes {
        match node {
            Node::Branch(items) => {
                let mut i = MAXWIDTH;
                let mut j = 0;
                for item in items {
                    let (l, h) = getwidth(item, groupwidths);
                    i = i.min(l);
                    j = j.max(h);
                }
                lo += i;
                hi += j;
            }
            Node::Atomic(p) | Node::Subpattern { p, .. } => {
                let (i, j) = getwidth(p, groupwidths);
                lo += i;
                hi += j;
            }
            Node::Repeat { min, max, item, .. } => {
                let (i, j) = getwidth(item, groupwidths);
                lo += i * (*min as u128);
                if *max == MAXREPEAT && j != 0 {
                    hi = MAXWIDTH;
                } else {
                    hi += j * (*max as u128);
                }
            }
            Node::Literal(_) | Node::NotLiteral(_) | Node::Any | Node::In(_) => {
                lo += 1;
                hi += 1;
            }
            Node::GroupRef(g) => {
                let (i, j) = groupwidths.get(*g as usize).copied().flatten().unwrap_or((0, 0));
                lo += i;
                hi += j;
            }
            Node::GroupRefExists { yes, no, .. } => {
                let (mut i, mut j) = getwidth(yes, groupwidths);
                match no {
                    Some(no) => {
                        let (l, h) = getwidth(no, groupwidths);
                        i = i.min(l);
                        j = j.max(h);
                    }
                    None => i = 0,
                }
                lo += i;
                hi += j;
            }
            Node::At(_) | Node::Assert { .. } | Node::AssertNot { .. } | Node::Failure => {}
        }
        lo = lo.min(MAXWIDTH);
        hi = hi.min(MAXWIDTH);
    }
    (lo.min(MAXWIDTH), hi.min(MAXWIDTH))
}

/// A token of the pattern: a single character, or a backslash followed by a character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tok {
    pub esc: bool,
    pub c: u8,
}

impl Tok {
    fn is(self, c: u8) -> bool {
        !self.esc && self.c == c
    }

    fn len(self) -> usize {
        if self.esc {
            2
        } else {
            1
        }
    }

    fn text(self) -> String {
        let c = show(self.c);
        if self.esc {
            format!("\\{}", c)
        } else {
            c
        }
    }
}

fn show(c: u8) -> String {
    if (0x20..0x7F).contains(&c) {
        (c as char).to_string()
    } else {
        format!("\\x{:02x}", c)
    }
}

fn show_bytes(s: &[u8]) -> String {
    s.iter().map(|c| show(*c)).collect()
}

pub(crate) struct Tokenizer<'a> {
    string: &'a [u8],
    index: usize,
    pub next: Option<Tok>,
}

impl<'a> Tokenizer<'a> {
    pub(crate) fn new(string: &'a [u8]) -> Result<Self> {
        let mut t = Tokenizer { string, index: 0, next: None };
        t.advance()?;
        Ok(t)
    }

    fn advance(&mut self) -> Result<()> {
        let Some(&c) = self.string.get(self.index) else {
            self.next = None;
            return Ok(());
        };
        if c == b'\\' {
            let Some(&d) = self.string.get(self.index + 1) else {
                return Err(error_at("bad escape (end of pattern)", self.string.len() - 1));
            };
            self.index += 2;
            self.next = Some(Tok { esc: true, c: d });
        } else {
            self.index += 1;
            self.next = Some(Tok { esc: false, c });
        }
        Ok(())
    }

    pub(crate) fn matchc(&mut self, c: u8) -> Result<bool> {
        if self.next.is_some_and(|t| t.is(c)) {
            self.advance()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) fn get(&mut self) -> Result<Option<Tok>> {
        let this = self.next;
        self.advance()?;
        Ok(this)
    }

    fn next_is(&self, pred: impl Fn(u8) -> bool) -> bool {
        self.next.is_some_and(|t| !t.esc && pred(t.c))
    }

    fn getwhile(&mut self, n: usize, pred: impl Fn(u8) -> bool) -> Result<Vec<u8>> {
        let mut result = Vec::new();
        for _ in 0..n {
            match self.next {
                Some(t) if !t.esc && pred(t.c) => result.push(t.c),
                _ => break,
            }
            self.advance()?;
        }
        Ok(result)
    }

    fn getuntil(&mut self, terminator: u8, name: &str) -> Result<Vec<u8>> {
        let mut result = Vec::new();
        loop {
            let c = self.next;
            self.advance()?;
            let Some(c) = c else {
                if result.is_empty() {
                    return Err(self.error(format!("missing {}", name), 0));
                }
                return Err(self.error(
                    format!("missing {}, unterminated name", terminator as char),
                    result.len(),
                ));
            };
            if c.is(terminator) {
                if result.is_empty() {
                    return Err(self.error(format!("missing {}", name), 1));
                }
                break;
            }
            if c.esc {
                result.push(b'\\');
            }
            result.push(c.c);
        }
        Ok(result)
    }

    pub(crate) fn tell(&self) -> usize {
        self.index - self.next.map_or(0, Tok::len)
    }

    fn seek(&mut self, index: usize) -> Result<()> {
        self.index = index;
        self.advance()
    }

    pub(crate) fn error(&self, msg: impl Into<String>, offset: usize) -> Error {
        error_at(msg, self.tell().saturating_sub(offset))
    }

    fn checkgroupname(&self, name: &[u8], offset: usize) -> Result<()> {
        let valid = name.first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
        if !valid {
            return Err(self.error(
                format!("bad character in group name '{}'", show_bytes(name)),
                name.len() + offset,
            ));
        }
        Ok(())
    }
}

pub(crate) fn error_at(msg: impl Into<String>, pos: usize) -> Error {
    Error::Value(format!("{} at position {}", msg.into(), pos))
}

fn is_octdigit(c: u8) -> bool {
    (b'0'..=b'7').contains(&c)
}

fn all_digits(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(u8::is_ascii_digit)
}

/// The decimal value of a string of digits, saturating.
fn decimal(digits: &[u8]) -> u64 {
    let mut value: u64 = 0;
    for d in digits {
        value = value.saturating_mul(10).saturating_add((d - b'0') as u64);
    }
    value
}

fn octal(digits: &[u8]) -> u32 {
    digits.iter().fold(0, |acc, d| acc * 8 + (d - b'0') as u32)
}

fn hexval(digits: &[u8]) -> u8 {
    digits.iter().fold(0u32, |acc, d| acc * 16 + (*d as char).to_digit(16).unwrap()) as u8
}

fn simple_escape(c: u8) -> Option<u8> {
    Some(match c {
        b'a' => 0x07,
        b'b' => 0x08,
        b'f' => 0x0C,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0B,
        b'\\' => b'\\',
        _ => return None,
    })
}

fn category_escape(c: u8) -> Option<Category> {
    Some(match c {
        b'd' => Category::Digit,
        b'D' => Category::NotDigit,
        b's' => Category::Space,
        b'S' => Category::NotSpace,
        b'w' => Category::Word,
        b'W' => Category::NotWord,
        _ => return None,
    })
}

fn flag_of(c: u8) -> Option<u32> {
    Some(match c {
        b'i' => FLAG_IGNORECASE,
        b'L' => FLAG_LOCALE,
        b'm' => FLAG_MULTILINE,
        b's' => FLAG_DOTALL,
        b'x' => FLAG_VERBOSE,
        b'a' => FLAG_ASCII,
        b'u' => FLAG_UNICODE,
        _ => return None,
    })
}

fn uniq(items: Vec<SetItem>) -> Vec<SetItem> {
    let mut seen = HashSet::with_capacity(items.len());
    items.into_iter().filter(|item| seen.insert(item.clone())).collect()
}

/// What the parser knows about the pattern as a whole.
pub(crate) struct ParseState {
    pub flags: u32,
    pub groupdict: IndexMap<String, u32>,
    /// The width of every closed group; `None` for group 0 and for groups that are still open.
    pub groupwidths: Vec<Option<(u128, u128)>>,
    lookbehindgroups: Option<u32>,
    grouprefpos: Vec<(u64, usize)>,
}

impl ParseState {
    fn groups(&self) -> u32 {
        self.groupwidths.len() as u32
    }

    fn checkgroup(&self, gid: u64) -> bool {
        gid < self.groups() as u64 && self.groupwidths[gid as usize].is_some()
    }
}

enum Inline {
    Global,
    Scoped(u32, u32),
}

struct Parser<'a> {
    source: Tokenizer<'a>,
    state: ParseState,
}

impl<'a> Parser<'a> {
    fn checklookbehindgroup(&self, gid: u64) -> Result<()> {
        if let Some(limit) = self.state.lookbehindgroups {
            if !self.state.checkgroup(gid) {
                return Err(self.source.error("cannot refer to an open group", 0));
            }
            if gid >= limit as u64 {
                return Err(self.source.error(
                    "cannot refer to group defined in the same lookbehind subpattern",
                    0,
                ));
            }
        }
        Ok(())
    }

    /// An escape inside a character class.
    fn class_escape(&mut self, escape: Tok) -> Result<SetItem> {
        let c = escape.c;
        if let Some(code) = simple_escape(c) {
            return Ok(SetItem::Literal(code));
        }
        if let Some(category) = category_escape(c) {
            return Ok(SetItem::Category(category));
        }
        if c == b'x' {
            let digits = self.source.getwhile(2, |d| d.is_ascii_hexdigit())?;
            if digits.len() != 2 {
                return Err(self.source.error(
                    format!("incomplete escape \\x{}", show_bytes(&digits)),
                    2 + digits.len(),
                ));
            }
            return Ok(SetItem::Literal(hexval(&digits)));
        }
        if is_octdigit(c) {
            let mut digits = vec![c];
            digits.extend(self.source.getwhile(2, is_octdigit)?);
            let value = octal(&digits);
            if value > 0o377 {
                return Err(self.source.error(
                    format!(
                        "octal escape value \\{} outside of range 0-0o377",
                        show_bytes(&digits)
                    ),
                    1 + digits.len(),
                ));
            }
            return Ok(SetItem::Literal(value as u8));
        }
        if c.is_ascii_digit() || c.is_ascii_alphabetic() {
            return Err(self.source.error(format!("bad escape {}", escape.text()), 2));
        }
        Ok(SetItem::Literal(c))
    }

    /// An escape outside of a character class.
    fn escape(&mut self, escape: Tok) -> Result<Node> {
        let c = escape.c;
        match c {
            b'A' => return Ok(Node::At(At::BeginningString)),
            b'b' => return Ok(Node::At(At::Boundary)),
            b'B' => return Ok(Node::At(At::NonBoundary)),
            b'Z' => return Ok(Node::At(At::EndString)),
            _ => {}
        }
        if let Some(category) = category_escape(c) {
            return Ok(Node::In(vec![SetItem::Category(category)]));
        }
        if let Some(code) = simple_escape(c) {
            return Ok(Node::Literal(code));
        }
        if c == b'x' {
            let digits = self.source.getwhile(2, |d| d.is_ascii_hexdigit())?;
            if digits.len() != 2 {
                return Err(self.source.error(
                    format!("incomplete escape \\x{}", show_bytes(&digits)),
                    2 + digits.len(),
                ));
            }
            return Ok(Node::Literal(hexval(&digits)));
        }
        if c == b'0' {
            let mut digits = vec![c];
            digits.extend(self.source.getwhile(2, is_octdigit)?);
            return Ok(Node::Literal(octal(&digits) as u8));
        }
        if c.is_ascii_digit() {
            // an octal escape or a decimal group reference
            let mut digits = vec![c];
            if self.source.next_is(|d| d.is_ascii_digit()) {
                digits.push(self.source.get()?.unwrap().c);
                if is_octdigit(digits[0])
                    && is_octdigit(digits[1])
                    && self.source.next_is(is_octdigit)
                {
                    digits.push(self.source.get()?.unwrap().c);
                    let value = octal(&digits);
                    if value > 0o377 {
                        return Err(self.source.error(
                            format!(
                                "octal escape value \\{} outside of range 0-0o377",
                                show_bytes(&digits)
                            ),
                            1 + digits.len(),
                        ));
                    }
                    return Ok(Node::Literal(value as u8));
                }
            }
            let group = decimal(&digits);
            if group < self.state.groups() as u64 {
                if !self.state.checkgroup(group) {
                    return Err(self
                        .source
                        .error("cannot refer to an open group", 1 + digits.len()));
                }
                self.checklookbehindgroup(group)?;
                return Ok(Node::GroupRef(group as u32));
            }
            return Err(self
                .source
                .error(format!("invalid group reference {}", group), digits.len()));
        }
        if c.is_ascii_alphabetic() {
            return Err(self.source.error(format!("bad escape {}", escape.text()), 2));
        }
        Ok(Node::Literal(c))
    }

    /// An alternation: `a|b|c`.
    fn parse_sub(&mut self, verbose: bool, nested: u32) -> Result<Vec<Node>> {
        if nested > 2 * MAXNESTING {
            return Err(self.source.error("the pattern is nested too deeply", 0));
        }
        let mut verbose = verbose;
        let mut items: Vec<Vec<Node>> = Vec::new();
        loop {
            let first = nested == 0 && items.is_empty();
            items.push(self.parse(verbose, nested + 1, first)?);
            if !self.source.matchc(b'|')? {
                break;
            }
            if nested == 0 {
                verbose = self.state.flags & FLAG_VERBOSE != 0;
            }
        }
        if items.len() == 1 {
            return Ok(items.pop().unwrap());
        }

        // move the common prefix of all alternatives out of the branch
        let mut common = 0;
        'prefix: loop {
            let Some(prefix) = items[0].get(common) else { break };
            for item in &items[1..] {
                match item.get(common) {
                    Some(node) if item_eq(node, prefix) => {}
                    _ => break 'prefix,
                }
            }
            common += 1;
        }
        let mut subpattern: Vec<Node> = Vec::new();
        if common > 0 {
            for item in items.iter_mut().skip(1) {
                item.drain(..common);
            }
            subpattern.extend(items[0].drain(..common));
        }

        // check whether the branch can be replaced by a character set
        let single = items.iter().all(|item| {
            item.len() == 1
                && match &item[0] {
                    Node::Literal(_) => true,
                    Node::In(set) => set.first() != Some(&SetItem::Negate),
                    _ => false,
                }
        });
        if single {
            let mut set = Vec::new();
            for item in items {
                match item.into_iter().next() {
                    Some(Node::Literal(c)) => set.push(SetItem::Literal(c)),
                    Some(Node::In(av)) => set.extend(av),
                    _ => unreachable!(),
                }
            }
            subpattern.push(Node::In(uniq(set)));
            return Ok(subpattern);
        }

        subpattern.push(Node::Branch(items));
        Ok(subpattern)
    }

    /// A sequence of items without alternation.
    fn parse(&mut self, verbose: bool, nested: u32, first: bool) -> Result<Vec<Node>> {
        let mut verbose = verbose;
        let mut subpattern: Vec<Node> = Vec::new();

        loop {
            let Some(this) = self.source.next else { break };
            if this.is(b'|') || this.is(b')') {
                break;
            }
            self.source.get()?;

            if verbose && !this.esc {
                // skip whitespace and comments
                if matches!(this.c, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C) {
                    continue;
                }
                if this.c == b'#' {
                    loop {
                        match self.source.get()? {
                            None => break,
                            Some(t) if t.is(b'\n') => break,
                            _ => {}
                        }
                    }
                    continue;
                }
            }

            if this.esc {
                let code = self.escape(this)?;
                subpattern.push(code);
                continue;
            }

            match this.c {
                b'[' => self.parse_set(&mut subpattern)?,
                b'*' | b'+' | b'?' | b'{' => self.parse_repeat(this, &mut subpattern)?,
                b'.' => subpattern.push(Node::Any),
                b'(' => self.parse_group(&mut verbose, nested, first, &mut subpattern)?,
                b'^' => subpattern.push(Node::At(At::Beginning)),
                b'$' => subpattern.push(Node::At(At::End)),
                c => subpattern.push(Node::Literal(c)),
            }
        }

        // unpack non-capturing groups
        if subpattern.iter().any(is_plain_group) {
            let mut unpacked = Vec::with_capacity(subpattern.len());
            for node in subpattern {
                match node {
                    Node::Subpattern { group: None, add_flags: 0, del_flags: 0, p } => {
                        unpacked.extend(p)
                    }
                    other => unpacked.push(other),
                }
            }
            subpattern = unpacked;
        }
        Ok(subpattern)
    }

    /// A character set; the opening bracket has been consumed.
    #[inline(never)]
    fn parse_set(&mut self, subpattern: &mut Vec<Node>) -> Result<()> {
        let here = self.source.tell() - 1;
        let mut set: Vec<SetItem> = Vec::new();
        let negate = self.source.matchc(b'^')?;
        loop {
            let Some(this) = self.source.get()? else {
                return Err(self
                    .source
                    .error("unterminated character set", self.source.tell() - here));
            };
            let code1 = if this.is(b']') && !set.is_empty() {
                break;
            } else if this.esc {
                self.class_escape(this)?
            } else {
                SetItem::Literal(this.c)
            };
            if self.source.matchc(b'-')? {
                // potential range
                let Some(that) = self.source.get()? else {
                    return Err(self.source.error(
                        "unterminated character set",
                        self.source.tell() - here,
                    ));
                };
                if that.is(b']') {
                    set.push(code1);
                    set.push(SetItem::Literal(b'-'));
                    break;
                }
                let code2 = if that.esc {
                    self.class_escape(that)?
                } else {
                    SetItem::Literal(that.c)
                };
                let bad = || {
                    self.source.error(
                        format!("bad character range {}-{}", this.text(), that.text()),
                        this.len() + 1 + that.len(),
                    )
                };
                match (code1, code2) {
                    (SetItem::Literal(lo), SetItem::Literal(hi)) => {
                        if hi < lo {
                            return Err(bad());
                        }
                        set.push(SetItem::Range(lo, hi));
                    }
                    _ => return Err(bad()),
                }
            } else {
                set.push(code1);
            }
        }

        let mut set = uniq(set);
        match set.as_slice() {
            [SetItem::Literal(c)] => {
                if negate {
                    subpattern.push(Node::NotLiteral(*c));
                } else {
                    subpattern.push(Node::Literal(*c));
                }
            }
            _ => {
                if negate {
                    set.insert(0, SetItem::Negate);
                }
                subpattern.push(Node::In(set));
            }
        }
        Ok(())
    }

    /// A quantifier, which applies to the last item of the sequence.
    #[inline(never)]
    fn parse_repeat(&mut self, this: Tok, subpattern: &mut Vec<Node>) -> Result<()> {
        // repeat the previous item
        let here = self.source.tell();
        let (mut min, mut max) = (0u32, MAXREPEAT);
        match this.c {
            b'?' => max = 1,
            b'*' => {}
            b'+' => min = 1,
            _ => {
                if self.source.next.is_some_and(|t| t.is(b'}')) {
                    subpattern.push(Node::Literal(b'{'));
                    return Ok(());
                }
                let mut lo = Vec::new();
                let mut hi = Vec::new();
                while self.source.next_is(|d| d.is_ascii_digit()) {
                    lo.push(self.source.get()?.unwrap().c);
                }
                if self.source.matchc(b',')? {
                    while self.source.next_is(|d| d.is_ascii_digit()) {
                        hi.push(self.source.get()?.unwrap().c);
                    }
                } else {
                    hi = lo.clone();
                }
                if !self.source.matchc(b'}')? {
                    subpattern.push(Node::Literal(b'{'));
                    self.source.seek(here)?;
                    return Ok(());
                }
                if !lo.is_empty() {
                    let value = decimal(&lo);
                    if value >= MAXREPEAT as u64 {
                        return Err(Error::Overflow(
                            "the repetition number is too large".into(),
                        ));
                    }
                    min = value as u32;
                }
                if !hi.is_empty() {
                    let value = decimal(&hi);
                    if value >= MAXREPEAT as u64 {
                        return Err(Error::Overflow(
                            "the repetition number is too large".into(),
                        ));
                    }
                    max = value as u32;
                    if max < min {
                        return Err(self.source.error(
                            "min repeat greater than max repeat",
                            self.source.tell() - here,
                        ));
                    }
                }
            }
        }
        // figure out which item to repeat
        let offset = self.source.tell() - here + 1;
        match subpattern.last() {
            None | Some(Node::At(_)) => {
                return Err(self.source.error("nothing to repeat", offset));
            }
            Some(Node::Repeat { .. }) => {
                return Err(self.source.error("multiple repeat", offset));
            }
            _ => {}
        }
        let item = match subpattern.pop().unwrap() {
            Node::Subpattern { group: None, add_flags: 0, del_flags: 0, p } => p,
            other => vec![other],
        };
        let kind = if self.source.matchc(b'?')? {
            RepeatKind::Min
        } else if self.source.matchc(b'+')? {
            RepeatKind::Possessive
        } else {
            RepeatKind::Max
        };
        subpattern.push(Node::Repeat { kind, min, max, item });
        Ok(())
    }

    /// Everything that starts with a parenthesis, which has been consumed.
    #[inline(never)]
    fn parse_group(
        &mut self,
        verbose: &mut bool,
        nested: u32,
        first: bool,
        subpattern: &mut Vec<Node>,
    ) -> Result<()> {
        let start = self.source.tell() - 1;
        let mut capture = true;
        let mut atomic = false;
        let mut name: Option<Vec<u8>> = None;
        let mut add_flags = 0;
        let mut del_flags = 0;
        if self.source.matchc(b'?')? {
            // options
            let Some(char) = self.source.get()? else {
                return Err(self.source.error("unexpected end of pattern", 0));
            };
            if char.is(b'P') {
                // python extensions
                if self.source.matchc(b'<')? {
                    // named group
                    let n = self.source.getuntil(b'>', "group name")?;
                    self.source.checkgroupname(&n, 1)?;
                    name = Some(n);
                } else if self.source.matchc(b'=')? {
                    // named backreference
                    let n = self.source.getuntil(b')', "group name")?;
                    self.source.checkgroupname(&n, 1)?;
                    let key = String::from_utf8_lossy(&n).into_owned();
                    let Some(&gid) = self.state.groupdict.get(&key) else {
                        return Err(self.source.error(
                            format!("unknown group name '{}'", key),
                            n.len() + 1,
                        ));
                    };
                    if !self.state.checkgroup(gid as u64) {
                        return Err(self
                            .source
                            .error("cannot refer to an open group", n.len() + 1));
                    }
                    self.checklookbehindgroup(gid as u64)?;
                    subpattern.push(Node::GroupRef(gid));
                    return Ok(());
                } else {
                    let Some(char) = self.source.get()? else {
                        return Err(self.source.error("unexpected end of pattern", 0));
                    };
                    return Err(self.source.error(
                        format!("unknown extension ?P{}", char.text()),
                        char.len() + 2,
                    ));
                }
            } else if char.is(b':') {
                // non-capturing group
                capture = false;
            } else if char.is(b'#') {
                // comment
                loop {
                    if self.source.next.is_none() {
                        return Err(self.source.error(
                            "missing ), unterminated comment",
                            self.source.tell() - start,
                        ));
                    }
                    if self.source.get()?.unwrap().is(b')') {
                        break;
                    }
                }
                return Ok(());
            } else if char.is(b'=') || char.is(b'!') || char.is(b'<') {
                // lookahead and lookbehind assertions
                let mut char = char;
                let mut behind = false;
                let mut saved = None;
                if char.is(b'<') {
                    let Some(next) = self.source.get()? else {
                        return Err(self.source.error("unexpected end of pattern", 0));
                    };
                    if !(next.is(b'=') || next.is(b'!')) {
                        return Err(self.source.error(
                            format!("unknown extension ?<{}", next.text()),
                            next.len() + 2,
                        ));
                    }
                    char = next;
                    behind = true;
                    saved = self.state.lookbehindgroups;
                    if saved.is_none() {
                        self.state.lookbehindgroups = Some(self.state.groups());
                    }
                }
                let p = self.parse_sub(*verbose, nested + 1)?;
                if behind && saved.is_none() {
                    self.state.lookbehindgroups = None;
                }
                if !self.source.matchc(b')')? {
                    return Err(self.source.error(
                        "missing ), unterminated subpattern",
                        self.source.tell() - start,
                    ));
                }
                if char.is(b'=') {
                    subpattern.push(Node::Assert { behind, p });
                } else if !p.is_empty() {
                    subpattern.push(Node::AssertNot { behind, p });
                } else {
                    subpattern.push(Node::Failure);
                }
                return Ok(());
            } else if char.is(b'(') {
                // conditional backreference group
                let condname = self.source.getuntil(b')', "group name")?;
                let condgroup: u64;
                if !all_digits(&condname) {
                    self.source.checkgroupname(&condname, 1)?;
                    let key = String::from_utf8_lossy(&condname).into_owned();
                    match self.state.groupdict.get(&key) {
                        Some(&gid) => condgroup = gid as u64,
                        None => {
                            return Err(self.source.error(
                                format!("unknown group name '{}'", key),
                                condname.len() + 1,
                            ));
                        }
                    }
                } else {
                    condgroup = decimal(&condname);
                    if condgroup == 0 {
                        return Err(self
                            .source
                            .error("bad group number", condname.len() + 1));
                    }
                    if condgroup >= MAXGROUPS {
                        return Err(self.source.error(
                            format!("invalid group reference {}", condgroup),
                            condname.len() + 1,
                        ));
                    }
                    if !self.state.grouprefpos.iter().any(|(g, _)| *g == condgroup) {
                        let pos = self.source.tell() - condname.len() - 1;
                        self.state.grouprefpos.push((condgroup, pos));
                    }
                }
                self.checklookbehindgroup(condgroup)?;
                let yes = self.parse(*verbose, nested + 1, false)?;
                let no = if self.source.matchc(b'|')? {
                    let no = self.parse(*verbose, nested + 1, false)?;
                    if self.source.next.is_some_and(|t| t.is(b'|')) {
                        return Err(self.source.error(
                            "conditional backref with more than two branches",
                            0,
                        ));
                    }
                    Some(no)
                } else {
                    None
                };
                if !self.source.matchc(b')')? {
                    return Err(self.source.error(
                        "missing ), unterminated subpattern",
                        self.source.tell() - start,
                    ));
                }
                subpattern.push(Node::GroupRefExists {
                    group: condgroup as u32,
                    yes,
                    no,
                });
                return Ok(());
            } else if char.is(b'>') {
                // non-capturing, atomic group
                capture = false;
                atomic = true;
            } else if !char.esc && (flag_of(char.c).is_some() || char.c == b'-') {
                // flags
                match self.parse_flags(char.c)? {
                    Inline::Global => {
                        if !first || !subpattern.is_empty() {
                            return Err(self.source.error(
                                "global flags not at the start of the expression",
                                self.source.tell() - start,
                            ));
                        }
                        *verbose = self.state.flags & FLAG_VERBOSE != 0;
                        return Ok(());
                    }
                    Inline::Scoped(add, del) => {
                        add_flags = add;
                        del_flags = del;
                        capture = false;
                    }
                }
            } else {
                return Err(self.source.error(
                    format!("unknown extension ?{}", char.text()),
                    char.len() + 1,
                ));
            }
        }

        // parse group contents
        let group = if capture {
            let gid = self.state.groups();
            self.state.groupwidths.push(None);
            if let Some(name) = &name {
                let key = String::from_utf8_lossy(name).into_owned();
                if let Some(ogid) = self.state.groupdict.get(&key) {
                    return Err(self.source.error(
                        format!(
                            "redefinition of group name '{}' as group {}; was group {}",
                            key, gid, ogid
                        ),
                        name.len() + 1,
                    ));
                }
                self.state.groupdict.insert(key, gid);
            }
            Some(gid)
        } else {
            None
        };
        let sub_verbose = (*verbose || add_flags & FLAG_VERBOSE != 0)
            && del_flags & FLAG_VERBOSE == 0;
        let p = self.parse_sub(sub_verbose, nested + 1)?;
        if !self.source.matchc(b')')? {
            return Err(self.source.error(
                "missing ), unterminated subpattern",
                self.source.tell() - start,
            ));
        }
        if let Some(gid) = group {
            self.state.groupwidths[gid as usize] =
                Some(getwidth(&p, &self.state.groupwidths));
        }
        if atomic {
            subpattern.push(Node::Atomic(p));
        } else {
            subpattern.push(Node::Subpattern { group, add_flags, del_flags, p });
        }
        Ok(())
    }

    fn parse_flags(&mut self, first: u8) -> Result<Inline> {
        let mut add_flags = 0;
        let mut del_flags = 0;
        let mut char = Tok { esc: false, c: first };
        if !char.is(b'-') {
            loop {
                let flag = flag_of(char.c).unwrap();
                if flag == FLAG_UNICODE {
                    return Err(self.source.error(
                        "bad inline flags: cannot use 'u' flag with a bytes pattern",
                        0,
                    ));
                }
                add_flags |= flag;
                if flag & TYPE_FLAGS != 0 && add_flags & TYPE_FLAGS != flag {
                    return Err(self.source.error(
                        "bad inline flags: flags 'a', 'u' and 'L' are incompatible",
                        0,
                    ));
                }
                match self.source.get()? {
                    None => return Err(self.source.error("missing -, : or )", 0)),
                    Some(t) => char = t,
                }
                if char.is(b')') || char.is(b'-') || char.is(b':') {
                    break;
                }
                if char.esc || flag_of(char.c).is_none() {
                    let msg = if !char.esc && char.c.is_ascii_alphabetic() {
                        "unknown flag"
                    } else {
                        "missing -, : or )"
                    };
                    return Err(self.source.error(msg, char.len()));
                }
            }
        }
        if char.is(b')') {
            self.state.flags |= add_flags;
            return Ok(Inline::Global);
        }
        if char.is(b'-') {
            match self.source.get()? {
                None => return Err(self.source.error("missing flag", 0)),
                Some(t) => char = t,
            }
            if char.esc || flag_of(char.c).is_none() {
                let msg = if !char.esc && char.c.is_ascii_alphabetic() {
                    "unknown flag"
                } else {
                    "missing flag"
                };
                return Err(self.source.error(msg, char.len()));
            }
            loop {
                let flag = flag_of(char.c).unwrap();
                if flag & TYPE_FLAGS != 0 {
                    return Err(self.source.error(
                        "bad inline flags: cannot turn off flags 'a', 'u' and 'L'",
                        0,
                    ));
                }
                del_flags |= flag;
                match self.source.get()? {
                    None => return Err(self.source.error("missing :", 0)),
                    Some(t) => char = t,
                }
                if char.is(b':') {
                    break;
                }
                if char.esc || flag_of(char.c).is_none() {
                    let msg = if !char.esc && char.c.is_ascii_alphabetic() {
                        "unknown flag"
                    } else {
                        "missing :"
                    };
                    return Err(self.source.error(msg, char.len()));
                }
            }
        }
        if add_flags & del_flags != 0 {
            return Err(self
                .source
                .error("bad inline flags: flag turned on and off", 1));
        }
        Ok(Inline::Scoped(add_flags, del_flags))
    }
}

fn is_plain_group(node: &Node) -> bool {
    matches!(node, Node::Subpattern { group: None, add_flags: 0, del_flags: 0, .. })
}

/// Parses a pattern into its intermediate form.
pub(crate) fn parse(pattern: &[u8], flags: u32) -> Result<(Vec<Node>, ParseState)> {
    let source = Tokenizer::new(pattern)?;
    let state = ParseState {
        flags,
        groupdict: IndexMap::new(),
        groupwidths: vec![None],
        lookbehindgroups: None,
        grouprefpos: Vec::new(),
    };
    let mut parser = Parser { source, state };
    let p = parser.parse_sub(flags & FLAG_VERBOSE != 0, 0)?;
    let flags = parser.state.flags;
    if flags & FLAG_UNICODE != 0 {
        return Err(Error::Value("cannot use UNICODE flag with a bytes pattern".into()));
    }
    if flags & FLAG_LOCALE != 0 && flags & FLAG_ASCII != 0 {
        return Err(Error::Value("ASCII and LOCALE flags are incompatible".into()));
    }
    if parser.source.next.is_some() {
        return Err(parser.source.error("unbalanced parenthesis", 0));
    }
    for (g, pos) in &parser.state.grouprefpos {
        if *g >= parser.state.groups() as u64 {
            return Err(error_at(format!("invalid group reference {}", g), *pos));
        }
    }
    Ok((p, parser.state))
}

/// A part of a replacement template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TemplatePart {
    Literal(Vec<u8>),
    Group(usize),
}

/// Parses a replacement template; a port of `re._parser.parse_template`.
pub(crate) fn parse_template(
    source: &[u8],
    groups: usize,
    groupindex: &IndexMap<String, u32>,
) -> Result<Vec<TemplatePart>> {
    let mut s = Tokenizer::new(source)?;
    let mut result = Vec::new();
    let mut literal: Vec<u8> = Vec::new();
    fn addgroup(
        s: &Tokenizer,
        result: &mut Vec<TemplatePart>,
        literal: &mut Vec<u8>,
        groups: usize,
        index: u64,
        pos: usize,
    ) -> Result<()> {
        if index > groups as u64 {
            return Err(s.error(format!("invalid group reference {}", index), pos));
        }
        if !literal.is_empty() {
            result.push(TemplatePart::Literal(std::mem::take(literal)));
        }
        result.push(TemplatePart::Group(index as usize));
        Ok(())
    }
    while let Some(this) = s.get()? {
        if !this.esc {
            literal.push(this.c);
            continue;
        }
        let c = this.c;
        if c == b'g' {
            if !s.matchc(b'<')? {
                return Err(s.error("missing <", 0));
            }
            let name = s.getuntil(b'>', "group name")?;
            let index = if !all_digits(&name) {
                s.checkgroupname(&name, 1)?;
                let key = String::from_utf8_lossy(&name).into_owned();
                match groupindex.get(&key) {
                    Some(&gid) => gid as u64,
                    None => return Err(Error::Index(format!("unknown group name '{}'", key))),
                }
            } else {
                let index = decimal(&name);
                if index >= MAXGROUPS {
                    return Err(
                        s.error(format!("invalid group reference {}", index), name.len() + 1)
                    );
                }
                index
            };
            addgroup(&s, &mut result, &mut literal, groups, index, name.len() + 1)?;
        } else if c == b'0' {
            let mut digits = vec![c];
            if s.next_is(is_octdigit) {
                digits.push(s.get()?.unwrap().c);
                if s.next_is(is_octdigit) {
                    digits.push(s.get()?.unwrap().c);
                }
            }
            literal.push((octal(&digits) & 0xFF) as u8);
        } else if c.is_ascii_digit() {
            let mut digits = vec![c];
            let mut isoctal = false;
            if s.next_is(|d| d.is_ascii_digit()) {
                digits.push(s.get()?.unwrap().c);
                if is_octdigit(c) && is_octdigit(digits[1]) && s.next_is(is_octdigit) {
                    digits.push(s.get()?.unwrap().c);
                    isoctal = true;
                    let value = octal(&digits);
                    if value > 0o377 {
                        return Err(s.error(
                            format!(
                                "octal escape value \\{} outside of range 0-0o377",
                                show_bytes(&digits)
                            ),
                            1 + digits.len(),
                        ));
                    }
                    literal.push(value as u8);
                }
            }
            if !isoctal {
                addgroup(&s, &mut result, &mut literal, groups, decimal(&digits), digits.len())?;
            }
        } else if let Some(code) = simple_escape(c) {
            literal.push(code);
        } else {
            if c.is_ascii_alphabetic() {
                return Err(s.error(format!("bad escape {}", this.text()), 2));
            }
            literal.push(b'\\');
            literal.push(c);
        }
    }
    if !literal.is_empty() {
        result.push(TemplatePart::Literal(literal));
    }
    Ok(result)
}
