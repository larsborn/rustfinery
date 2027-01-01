//! A regular expression engine with the semantics of Python's `re` module for byte strings.
//!
//! The engine is a port of CPython 3.13's `re`: the parser and compiler of `Lib/re` and the
//! backtracking matcher of `Modules/_sre`. Patterns and subjects are byte strings, so `\w`,
//! `\d`, `\s`, `\b` and case folding are ASCII-only, as they are for bytes patterns in Python.
//! Everything that `re` accepts for bytes patterns is supported, except for the `LOCALE` flag.
//!
//! ```
//! use rustfinery::pyre::{Flags, Regex};
//! let regex = Regex::new(br"(?P<key>\w+)=(\d+)", Flags::NONE).unwrap();
//! let m = regex.search(b"a=1, bc=23", 2, usize::MAX).unwrap();
//! assert_eq!(m.span(0), Some((5, 10)));
//! assert_eq!(m.name("key"), Some(&b"bc"[..]));
//! assert_eq!(regex.sub(br"\2=\g<key>", b"a=1, bc=23", 0).unwrap(), b"1=a, 23=bc");
//! ```

mod compiler;
mod parser;
mod vm;

use std::ops::{BitOr, BitOrAssign};

use indexmap::IndexMap;

use crate::error::{Error, Result};
use compiler::Program;
use parser::TemplatePart;
use vm::State;

/// Compilation flags; the values are the ones of the `re` module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Flags(u32);

impl Flags {
    pub const NONE: Flags = Flags(0);
    /// `re.IGNORECASE`: ASCII letters match regardless of case.
    pub const IGNORECASE: Flags = Flags(parser::FLAG_IGNORECASE);
    /// `re.MULTILINE`: `^` and `$` also match at line feeds.
    pub const MULTILINE: Flags = Flags(parser::FLAG_MULTILINE);
    /// `re.DOTALL`: `.` also matches a line feed.
    pub const DOTALL: Flags = Flags(parser::FLAG_DOTALL);
    /// `re.VERBOSE`: whitespace and comments in the pattern are ignored.
    pub const VERBOSE: Flags = Flags(parser::FLAG_VERBOSE);
    /// `re.ASCII`: has no effect, because bytes patterns are always ASCII-only.
    pub const ASCII: Flags = Flags(parser::FLAG_ASCII);

    /// The integer value of the flags, as in Python.
    pub fn bits(self) -> u32 {
        self.0
    }

    pub fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    /// The flags that the letters of an inline flag group stand for (`i`, `m`, `s`, `x`, `a`).
    pub fn from_letters(letters: &str) -> Result<Flags> {
        let mut flags = Flags::NONE;
        for letter in letters.chars() {
            flags |= match letter {
                'i' => Flags::IGNORECASE,
                'm' => Flags::MULTILINE,
                's' => Flags::DOTALL,
                'x' => Flags::VERBOSE,
                'a' => Flags::ASCII,
                _ => return Err(Error::Value(format!("unknown flag {:?}", letter))),
            };
        }
        Ok(flags)
    }
}

impl BitOr for Flags {
    type Output = Flags;
    fn bitor(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }
}

impl BitOrAssign for Flags {
    fn bitor_assign(&mut self, other: Flags) {
        self.0 |= other.0;
    }
}

/// A compiled regular expression; the equivalent of `re.Pattern` for a bytes pattern.
pub struct Regex {
    pattern: Vec<u8>,
    prog: Program,
    /// The name of each group, indexed by group number.
    names: Vec<Option<String>>,
    groupindex: IndexMap<String, usize>,
}

impl std::fmt::Debug for Regex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Regex({:?})", String::from_utf8_lossy(&self.pattern))
    }
}

impl Regex {
    /// Compiles a pattern; the equivalent of `re.compile(pattern, flags)`. A pattern that
    /// Python rejects is rejected with an error.
    pub fn new(pattern: &[u8], flags: Flags) -> Result<Regex> {
        // The parser and the compiler are recursive, and Python permits several hundred levels
        // of nesting. The number of parentheses bounds the depth of the nesting; patterns that
        // could be nested deeply are compiled on a thread with a stack that is large enough.
        let parentheses = pattern.iter().filter(|b| **b == b'(').count();
        let prog = if parentheses <= 64 {
            compiler::compile(pattern, flags.0)?
        } else {
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(32 << 20)
                    .spawn_scoped(scope, || compiler::compile(pattern, flags.0))
                    .map_err(|error| Error::Value(format!("cannot compile the pattern: {}", error)))?
                    .join()
                    .unwrap_or_else(|_| Err(Error::Value("cannot compile the pattern".into())))
            })?
        };
        let mut names = vec![None; prog.groups + 1];
        let mut groupindex = IndexMap::new();
        for (name, index) in &prog.groupindex {
            names[*index as usize] = Some(name.clone());
            groupindex.insert(name.clone(), *index as usize);
        }
        Ok(Regex { pattern: pattern.to_vec(), prog, names, groupindex })
    }

    /// The pattern that this was compiled from.
    pub fn pattern(&self) -> &[u8] {
        &self.pattern
    }

    /// The flags of the pattern, including global inline flags like `(?i)`.
    pub fn flags(&self) -> Flags {
        Flags(self.prog.flags)
    }

    /// The number of capture groups.
    pub fn groups(&self) -> usize {
        self.prog.groups
    }

    /// The numbers of the named groups, in the order of their definition.
    pub fn groupindex(&self) -> &IndexMap<String, usize> {
        &self.groupindex
    }

    /// The name of a group, if it has one.
    pub fn group_name(&self, group: usize) -> Option<&str> {
        self.names.get(group)?.as_deref()
    }

    fn new_match<'r, 's>(
        &'r self,
        state: &State<'r, 's>,
        subject: &'s [u8],
        pos: usize,
        endpos: usize,
    ) -> Match<'r, 's> {
        let mut spans = Vec::with_capacity(2 * (self.prog.groups + 1));
        for group in 0..=self.prog.groups {
            let (start, end) = state.span(group).unwrap_or((vm::NULLP, vm::NULLP));
            spans.push(start);
            spans.push(end);
        }
        let lastindex = if state.lastindex >= 0 { Some(state.lastindex as usize) } else { None };
        Match { regex: self, subject, spans, pos, endpos, lastindex }
    }

    /// `pattern.match(subject, pos, endpos)`: a match that starts at `pos`. Use `0` and
    /// `usize::MAX` to match in the entire subject. As in Python, `^` and lookbehinds see the
    /// subject before `pos`, but nothing sees the subject behind `endpos`.
    pub fn match_at<'r, 's>(
        &'r self,
        subject: &'s [u8],
        pos: usize,
        endpos: usize,
    ) -> Option<Match<'r, 's>> {
        let mut state = State::new(&self.prog, subject, pos, endpos);
        let (pos, endpos) = (state.start, state.end);
        state.match_here().then(|| self.new_match(&state, subject, pos, endpos))
    }

    /// `pattern.fullmatch(subject, pos, endpos)`: a match from `pos` to `endpos`.
    pub fn fullmatch<'r, 's>(
        &'r self,
        subject: &'s [u8],
        pos: usize,
        endpos: usize,
    ) -> Option<Match<'r, 's>> {
        let mut state = State::new(&self.prog, subject, pos, endpos);
        let (pos, endpos) = (state.start, state.end);
        state.match_all = true;
        state.match_here().then(|| self.new_match(&state, subject, pos, endpos))
    }

    /// `pattern.search(subject, pos, endpos)`: the first match at or behind `pos`.
    pub fn search<'r, 's>(
        &'r self,
        subject: &'s [u8],
        pos: usize,
        endpos: usize,
    ) -> Option<Match<'r, 's>> {
        let mut state = State::new(&self.prog, subject, pos, endpos);
        let (pos, endpos) = (state.start, state.end);
        state.search().then(|| self.new_match(&state, subject, pos, endpos))
    }

    /// `pattern.finditer(subject, pos, endpos)`: all non-overlapping matches. An empty match
    /// is found where the previous match ended only if that match was not empty, as in Python.
    pub fn find_iter<'r, 's>(
        &'r self,
        subject: &'s [u8],
        pos: usize,
        endpos: usize,
    ) -> FindIter<'r, 's> {
        let state = State::new(&self.prog, subject, pos, endpos);
        let (pos, endpos) = (state.start, state.end);
        FindIter { regex: self, subject, state, pos, endpos, done: false }
    }

    /// `pattern.split(subject, maxsplit)`: the pieces between the matches, with the capture
    /// groups of each match in between. A group that did not match yields `None`. No more than
    /// `maxsplit` splits are made unless it is zero.
    pub fn split<'s>(&self, subject: &'s [u8], maxsplit: usize) -> Vec<Option<&'s [u8]>> {
        let mut state = State::new(&self.prog, subject, 0, usize::MAX);
        let mut list = Vec::new();
        let mut n = 0;
        let mut last = state.start;
        while maxsplit == 0 || n < maxsplit {
            state.reset();
            state.ptr = state.start;
            if !state.search() {
                break;
            }
            list.push(Some(&subject[last..state.start]));
            for group in 1..=self.prog.groups {
                list.push(state.span(group).map(|(start, end)| slice(subject, start, end)));
            }
            n += 1;
            state.must_advance = state.ptr == state.start;
            state.start = state.ptr;
            last = state.ptr;
        }
        list.push(Some(&subject[last..]));
        list
    }

    /// Compiles a replacement template in the syntax of `re.sub`: `\1`, `\g<1>`, `\g<name>`
    /// and the escapes for control characters.
    pub fn template(&self, repl: &[u8]) -> Result<Template> {
        if !repl.contains(&b'\\') {
            return Ok(Template { parts: vec![TemplatePart::Literal(repl.to_vec())] });
        }
        let parts = parser::parse_template(repl, self.prog.groups, &self.prog.groupindex)?;
        Ok(Template { parts })
    }

    /// `pattern.sub(repl, subject, count)`: replaces the matches with the expansion of a
    /// template. No more than `count` matches are replaced unless it is zero.
    pub fn sub(&self, repl: &[u8], subject: &[u8], count: usize) -> Result<Vec<u8>> {
        Ok(self.subn(repl, subject, count)?.0)
    }

    /// `pattern.subn(repl, subject, count)`: like `sub`, and the number of replacements.
    pub fn subn(&self, repl: &[u8], subject: &[u8], count: usize) -> Result<(Vec<u8>, usize)> {
        let template = self.template(repl)?;
        self.subn_with(subject, count, |m, out| {
            template.expand_into(m, out);
            Ok(())
        })
    }

    /// `pattern.sub(function, subject, count)`: replaces each match with the result of a
    /// function.
    pub fn sub_with<F>(&self, subject: &[u8], count: usize, mut repl: F) -> Result<Vec<u8>>
    where
        F: FnMut(&Match) -> Result<Vec<u8>>,
    {
        let (result, _) = self.subn_with(subject, count, |m, out| {
            out.extend_from_slice(&repl(m)?);
            Ok(())
        })?;
        Ok(result)
    }

    /// The general form of `sub`: the function appends the replacement of a match to the
    /// output. Returns the result and the number of replacements.
    pub fn subn_with<F>(&self, subject: &[u8], count: usize, mut repl: F) -> Result<(Vec<u8>, usize)>
    where
        F: FnMut(&Match, &mut Vec<u8>) -> Result<()>,
    {
        let mut state = State::new(&self.prog, subject, 0, usize::MAX);
        let mut out = Vec::with_capacity(subject.len());
        let mut n = 0;
        let mut i = 0;
        while count == 0 || n < count {
            state.reset();
            state.ptr = state.start;
            if !state.search() {
                break;
            }
            let (b, e) = (state.start, state.ptr);
            if i < b {
                out.extend_from_slice(&subject[i..b]);
            }
            let m = self.new_match(&state, subject, 0, subject.len());
            repl(&m, &mut out)?;
            i = e;
            n += 1;
            state.must_advance = state.ptr == state.start;
            state.start = state.ptr;
        }
        if i < subject.len() {
            out.extend_from_slice(&subject[i..]);
        }
        Ok((out, n))
    }
}

fn slice(subject: &[u8], start: usize, end: usize) -> &[u8] {
    subject.get(start..end).unwrap_or(&[])
}

/// `re.escape(pattern)`: escapes the special characters in a byte string.
pub fn escape(pattern: &[u8]) -> Vec<u8> {
    const SPECIAL: &[u8] = b"()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c";
    let mut out = Vec::with_capacity(pattern.len() * 2);
    for b in pattern {
        if SPECIAL.contains(b) {
            out.push(b'\\');
        }
        out.push(*b);
    }
    out
}

/// A compiled replacement template.
#[derive(Clone, Debug)]
pub struct Template {
    parts: Vec<TemplatePart>,
}

impl Template {
    /// `match.expand(template)`; groups that did not match expand to nothing.
    pub fn expand(&self, m: &Match) -> Vec<u8> {
        let mut out = Vec::new();
        self.expand_into(m, &mut out);
        out
    }

    fn expand_into(&self, m: &Match, out: &mut Vec<u8>) {
        for part in &self.parts {
            match part {
                TemplatePart::Literal(literal) => out.extend_from_slice(literal),
                TemplatePart::Group(group) => {
                    if let Some(value) = m.group(*group) {
                        out.extend_from_slice(value);
                    }
                }
            }
        }
    }
}

/// A match; the equivalent of `re.Match`.
#[derive(Clone)]
pub struct Match<'r, 's> {
    regex: &'r Regex,
    subject: &'s [u8],
    /// Start and end of every group; `usize::MAX` for groups that did not match.
    spans: Vec<usize>,
    pos: usize,
    endpos: usize,
    lastindex: Option<usize>,
}

impl<'r, 's> Match<'r, 's> {
    /// The regular expression that matched.
    pub fn regex(&self) -> &'r Regex {
        self.regex
    }

    /// The subject that was searched; offsets refer to it.
    pub fn subject(&self) -> &'s [u8] {
        self.subject
    }

    /// Where the match starts.
    pub fn start(&self) -> usize {
        self.spans[0]
    }

    /// Where the match ends.
    pub fn end(&self) -> usize {
        self.spans[1]
    }

    /// The matched bytes.
    pub fn as_bytes(&self) -> &'s [u8] {
        slice(self.subject, self.spans[0], self.spans[1])
    }

    /// `match.span(group)`: where a group matched; `None` if it did not take part in the match
    /// or does not exist.
    pub fn span(&self, group: usize) -> Option<(usize, usize)> {
        let start = *self.spans.get(2 * group)?;
        let end = self.spans[2 * group + 1];
        (start != vm::NULLP).then_some((start, end))
    }

    /// `match.group(group)`: what a group matched; `None` if it did not take part in the match
    /// or does not exist.
    pub fn group(&self, group: usize) -> Option<&'s [u8]> {
        let (start, end) = self.span(group)?;
        Some(slice(self.subject, start, end))
    }

    /// `match.group(name)`: what a named group matched.
    pub fn name(&self, name: &str) -> Option<&'s [u8]> {
        self.group(*self.regex.groupindex.get(name)?)
    }

    /// `match.groups()`: what the groups from 1 on matched.
    pub fn groups(&self) -> Vec<Option<&'s [u8]>> {
        (1..=self.regex.groups()).map(|group| self.group(group)).collect()
    }

    /// `match.groupdict()`: what the named groups matched.
    pub fn groupdict(&self) -> IndexMap<&'r str, Option<&'s [u8]>> {
        self.regex
            .groupindex
            .iter()
            .map(|(name, group)| (name.as_str(), self.group(*group)))
            .collect()
    }

    /// `match.lastindex`: the number of the capture group that was closed last.
    pub fn lastindex(&self) -> Option<usize> {
        self.lastindex
    }

    /// `match.lastgroup`: the name of the capture group that was closed last.
    pub fn lastgroup(&self) -> Option<&'r str> {
        self.regex.group_name(self.lastindex?)
    }

    /// `match.pos`: where the search started.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// `match.endpos`: where the subject ended for the search.
    pub fn endpos(&self) -> usize {
        self.endpos
    }

    /// `match.expand(template)`.
    pub fn expand(&self, template: &[u8]) -> Result<Vec<u8>> {
        Ok(self.regex.template(template)?.expand(self))
    }
}

impl std::fmt::Debug for Match<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Match(span=({}, {}), match={:?})",
            self.start(),
            self.end(),
            String::from_utf8_lossy(self.as_bytes())
        )
    }
}

/// The iterator of `Regex::find_iter`.
pub struct FindIter<'r, 's> {
    regex: &'r Regex,
    subject: &'s [u8],
    state: State<'r, 's>,
    pos: usize,
    endpos: usize,
    done: bool,
}

impl<'r, 's> Iterator for FindIter<'r, 's> {
    type Item = Match<'r, 's>;

    fn next(&mut self) -> Option<Match<'r, 's>> {
        if self.done {
            return None;
        }
        let state = &mut self.state;
        state.reset();
        state.ptr = state.start;
        if !state.search() {
            self.done = true;
            return None;
        }
        let m = self.regex.new_match(state, self.subject, self.pos, self.endpos);
        state.must_advance = state.ptr == state.start;
        state.start = state.ptr;
        Some(m)
    }
}
