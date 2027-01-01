//! A regular expression engine with the semantics of Python's `re` module for str patterns.
//!
//! This is `crate::pyre` (a port of CPython 3.13's `re`) adapted to patterns and subjects that
//! are sequences of Unicode code points: `\w`, `\d`, `\s`, `\b` and case folding follow the
//! Unicode rules of str patterns (tables generated from CPython), `\uXXXX` and `\UXXXXXXXX`
//! escapes are accepted, and the `ASCII` flag selects the ASCII rules. It lives here because
//! `crate::pyre` handles byte strings only; Pygments compiles str patterns.

mod compiler;
mod parser;
pub mod tables;
pub mod uni;
mod vm;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use compiler::Program;
use vm::State;

pub const IGNORECASE: u32 = parser::FLAG_IGNORECASE;
pub const MULTILINE: u32 = parser::FLAG_MULTILINE;
pub const DOTALL: u32 = parser::FLAG_DOTALL;
pub const UNICODE: u32 = parser::FLAG_UNICODE;
pub const VERBOSE: u32 = parser::FLAG_VERBOSE;
pub const ASCII: u32 = parser::FLAG_ASCII;

/// A compiled regular expression over code points; the equivalent of `re.Pattern` for a str
/// pattern.
pub struct Regex {
    pattern: Vec<u32>,
    prog: Program,
    groupindex: IndexMap<String, usize>,
}

impl std::fmt::Debug for Regex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text: String = self.pattern.iter().map(|c| char::from_u32(*c).unwrap_or('\u{FFFD}')).collect();
        write!(f, "Regex({:?})", text)
    }
}

/// Converts a string into code points.
pub fn codepoints(text: &str) -> Vec<u32> {
    text.chars().map(|c| c as u32).collect()
}

impl Regex {
    /// Compiles a pattern given as code points; the equivalent of `re.compile(pattern, flags)`.
    pub fn new(pattern: &[u32], flags: u32) -> Result<Regex> {
        let parentheses = pattern.iter().filter(|c| **c == 0x28).count();
        let prog = if parentheses <= 64 && pattern.len() < 4096 {
            compiler::compile(pattern, flags)?
        } else {
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(64 << 20)
                    .spawn_scoped(scope, || compiler::compile(pattern, flags))
                    .map_err(|error| Error::Value(format!("cannot compile the pattern: {}", error)))?
                    .join()
                    .unwrap_or_else(|_| Err(Error::Value("cannot compile the pattern".into())))
            })?
        };
        let mut groupindex = IndexMap::new();
        for (name, index) in &prog.groupindex {
            groupindex.insert(name.clone(), *index as usize);
        }
        Ok(Regex { pattern: pattern.to_vec(), prog, groupindex })
    }

    /// Compiles a pattern given as a string.
    pub fn compile(pattern: &str, flags: u32) -> Result<Regex> {
        Regex::new(&codepoints(pattern), flags)
    }

    /// The flags of the pattern, including global inline flags and `UNICODE`.
    pub fn flags(&self) -> u32 {
        self.prog.flags
    }

    /// The number of capture groups.
    pub fn groups(&self) -> usize {
        self.prog.groups
    }

    pub fn groupindex(&self) -> &IndexMap<String, usize> {
        &self.groupindex
    }

    fn new_match<'r, 's>(&'r self, state: &State<'r, 's>, subject: &'s [u32]) -> Match<'s> {
        let mut spans = Vec::with_capacity(2 * (self.prog.groups + 1));
        for group in 0..=self.prog.groups {
            let (start, end) = state.span(group).unwrap_or((vm::NULLP, vm::NULLP));
            spans.push(start);
            spans.push(end);
        }
        Match { subject, spans }
    }

    /// `pattern.match(subject, pos, endpos)`.
    pub fn match_at<'s>(&self, subject: &'s [u32], pos: usize, endpos: usize) -> Option<Match<'s>> {
        let mut state = State::new(&self.prog, subject, pos, endpos);
        state.match_here().then(|| self.new_match(&state, subject))
    }

    /// `pattern.fullmatch(subject, pos, endpos)`.
    pub fn fullmatch<'s>(&self, subject: &'s [u32], pos: usize, endpos: usize) -> Option<Match<'s>> {
        let mut state = State::new(&self.prog, subject, pos, endpos);
        state.match_all = true;
        state.match_here().then(|| self.new_match(&state, subject))
    }

    /// `pattern.search(subject, pos, endpos)`.
    pub fn search<'s>(&self, subject: &'s [u32], pos: usize, endpos: usize) -> Option<Match<'s>> {
        let mut state = State::new(&self.prog, subject, pos, endpos);
        state.search().then(|| self.new_match(&state, subject))
    }

    /// `pattern.finditer(subject)`.
    pub fn find_iter<'r, 's>(&'r self, subject: &'s [u32]) -> FindIter<'r, 's> {
        self.find_iter_from(subject, 0)
    }

    /// `pattern.finditer(subject, pos)`.
    pub fn find_iter_from<'r, 's>(&'r self, subject: &'s [u32], pos: usize) -> FindIter<'r, 's> {
        let state = State::new(&self.prog, subject, pos, usize::MAX);
        FindIter { regex: self, subject, state, done: false }
    }

    /// `pattern.findall(subject)` for patterns without groups: the matched texts.
    pub fn find_all<'s>(&self, subject: &'s [u32]) -> Vec<&'s [u32]> {
        self.find_iter(subject).map(|m| m.as_slice()).collect()
    }

    /// `pattern.sub(repl, subject)` with a literal replacement.
    pub fn sub_literal(&self, repl: &[u32], subject: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(subject.len());
        let mut last = 0;
        for m in self.find_iter(subject) {
            out.extend_from_slice(&subject[last..m.start()]);
            out.extend_from_slice(repl);
            last = m.end();
        }
        out.extend_from_slice(&subject[last..]);
        out
    }
}

/// A match; the equivalent of `re.Match`.
#[derive(Clone, Debug)]
pub struct Match<'s> {
    subject: &'s [u32],
    spans: Vec<usize>,
}

impl<'s> Match<'s> {
    pub fn start(&self) -> usize {
        self.spans[0]
    }

    pub fn end(&self) -> usize {
        self.spans[1]
    }

    /// The subject that was matched.
    pub fn subject(&self) -> &'s [u32] {
        self.subject
    }

    pub fn as_slice(&self) -> &'s [u32] {
        &self.subject[self.spans[0]..self.spans[1]]
    }

    /// The matched text.
    pub fn text(&self) -> String {
        to_string(self.as_slice())
    }

    /// `match.span(group)`; `None` if the group did not take part in the match.
    pub fn span(&self, group: usize) -> Option<(usize, usize)> {
        let start = *self.spans.get(2 * group)?;
        let end = self.spans[2 * group + 1];
        (start != vm::NULLP).then_some((start, end))
    }

    /// `match.group(group)`.
    pub fn group(&self, group: usize) -> Option<&'s [u32]> {
        let (start, end) = self.span(group)?;
        Some(&self.subject[start..end])
    }

    /// `match.group(group)` as a string.
    pub fn group_text(&self, group: usize) -> Option<String> {
        self.group(group).map(to_string)
    }

    /// The number of groups.
    pub fn groups(&self) -> usize {
        self.spans.len() / 2 - 1
    }
}

/// Converts code points into a string; lone surrogates become U+FFFD.
pub fn to_string(text: &[u32]) -> String {
    text.iter().map(|c| char::from_u32(*c).unwrap_or('\u{FFFD}')).collect()
}

/// The iterator of `Regex::find_iter`.
pub struct FindIter<'r, 's> {
    regex: &'r Regex,
    subject: &'s [u32],
    state: State<'r, 's>,
    done: bool,
}

impl<'r, 's> Iterator for FindIter<'r, 's> {
    type Item = Match<'s>;

    fn next(&mut self) -> Option<Match<'s>> {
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
        let m = self.regex.new_match(state, self.subject);
        state.must_advance = state.ptr == state.start;
        state.start = state.ptr;
        Some(m)
    }
}
