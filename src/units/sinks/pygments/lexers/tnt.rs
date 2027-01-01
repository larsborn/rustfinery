//! `TNTLexer.get_tokens_unprocessed` (Typographic Number Theory), a recursive descent lexer.

use std::collections::HashSet;

use super::ports::{attr_regex, attr_set};
use crate::error::Result;
use crate::units::sinks::pygments::engine::{Lexer, Tok};
use crate::units::sinks::pygments::token::{t, TokenType};
use crate::units::sinks::pygments::ure::{self, Regex};

/// The exceptions that the Python methods raise and catch.
enum Fail {
    Assertion,
    /// `IndexError`: a look past the end of the text.
    Index,
    Recursion,
}

type R<T> = std::result::Result<T, Fail>;

/// The depth of nested `formula` and `term` calls at which Python raises `RecursionError`. The
/// exact depth depends on the frames of the caller (the limit is 1000 frames); this is the
/// depth when `get_tokens` is called from a short script.
const RECURSION_LIMIT: usize = 990;

struct Tnt<'a> {
    text: &'a [u32],
    cur: Vec<Tok>,
    depth: usize,
    logic: HashSet<u32>,
    operators: HashSet<u32>,
    variables: HashSet<u32>,
    primes: HashSet<u32>,
    negators: HashSet<u32>,
    quantifiers: HashSet<u32>,
    numbers: HashSet<u32>,
    whitespace: HashSet<u32>,
    rules: Regex,
    linenos: Regex,
    comment: Regex,
}

fn chars(set: &HashSet<String>) -> HashSet<u32> {
    set.iter().flat_map(|x| x.chars().map(|c| c as u32)).collect()
}

impl<'a> Tnt<'a> {
    fn at(&self, i: usize) -> R<u32> {
        self.text.get(i).copied().ok_or(Fail::Index)
    }

    fn slice(&self, a: usize, b: usize) -> String {
        let b = b.min(self.text.len());
        ure::to_string(if a < b { &self.text[a..b] } else { &[] })
    }

    fn push(&mut self, i: usize, tt: TokenType, a: usize, b: usize) {
        let v = self.slice(a, b);
        self.cur.push((i, tt, v));
    }

    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > RECURSION_LIMIT {
            return Err(Fail::Recursion);
        }
        Ok(())
    }

    fn whitespace(&mut self, start: usize, required: bool) -> R<usize> {
        let mut end = start;
        while end < self.text.len() && self.whitespace.contains(&self.text[end]) {
            end += 1;
        }
        if required && end == start {
            return Err(Fail::Assertion);
        }
        if end != start {
            self.push(start, t::Text(), start, end);
        }
        Ok(end)
    }

    fn variable(&mut self, start: usize) -> R<usize> {
        if !self.variables.contains(&self.at(start)?) {
            return Err(Fail::Assertion);
        }
        let mut end = start + 1;
        while self.primes.contains(&self.at(end)?) {
            end += 1;
        }
        self.push(start, t::NameVariable(), start, end);
        Ok(end)
    }

    fn term(&mut self, start: usize) -> R<usize> {
        self.enter()?;
        let result = self.term_inner(start);
        self.depth -= 1;
        result
    }

    fn term_inner(&mut self, start: usize) -> R<usize> {
        let c = self.at(start)?;
        if c == 'S' as u32 {
            let mut end = start + 1;
            while self.at(end)? == 'S' as u32 {
                end += 1;
            }
            self.push(start, t::NumberInteger(), start, end);
            return self.term(end);
        }
        if c == '0' as u32 {
            self.push(start, t::NumberInteger(), start, start + 1);
            return Ok(start + 1);
        }
        if self.variables.contains(&c) {
            self.enter()?;
            let result = self.variable(start);
            self.depth -= 1;
            return result;
        }
        if c == '(' as u32 {
            self.push(start, t::Punctuation(), start, start + 1);
            let start = self.term(start + 1)?;
            if !self.operators.contains(&self.at(start)?) {
                return Err(Fail::Assertion);
            }
            self.push(start, t::Operator(), start, start + 1);
            let start = self.term(start + 1)?;
            if self.at(start)? != ')' as u32 {
                return Err(Fail::Assertion);
            }
            self.push(start, t::Punctuation(), start, start + 1);
            return Ok(start + 1);
        }
        Err(Fail::Assertion)
    }

    fn formula(&mut self, start: usize) -> R<usize> {
        self.enter()?;
        let result = self.formula_inner(start);
        self.depth -= 1;
        result
    }

    fn formula_inner(&mut self, start: usize) -> R<usize> {
        let c = self.at(start)?;
        if self.negators.contains(&c) {
            let mut end = start + 1;
            while self.negators.contains(&self.at(end)?) {
                end += 1;
            }
            self.push(start, t::Operator(), start, end);
            return self.formula(end);
        }
        if self.quantifiers.contains(&c) {
            self.push(start, t::KeywordDeclaration(), start, start + 1);
            self.enter()?;
            let start = self.variable(start + 1);
            self.depth -= 1;
            let start = start?;
            if self.at(start)? != ':' as u32 {
                return Err(Fail::Assertion);
            }
            self.push(start, t::Punctuation(), start, start + 1);
            return self.formula(start + 1);
        }
        if c == '<' as u32 {
            self.push(start, t::Punctuation(), start, start + 1);
            let start = self.formula(start + 1)?;
            if !self.logic.contains(&self.at(start)?) {
                return Err(Fail::Assertion);
            }
            self.push(start, t::Operator(), start, start + 1);
            let start = self.formula(start + 1)?;
            if self.at(start)? != '>' as u32 {
                return Err(Fail::Assertion);
            }
            self.push(start, t::Punctuation(), start, start + 1);
            return Ok(start + 1);
        }
        let start = self.term(start)?;
        if self.at(start)? != '=' as u32 {
            return Err(Fail::Assertion);
        }
        self.push(start, t::Operator(), start, start + 1);
        self.term(start + 1)
    }

    fn rule(&mut self, start: usize) -> R<usize> {
        let Some(m) = self.rules.match_at(self.text, start, usize::MAX) else {
            return Err(Fail::Assertion);
        };
        let end = m.end();
        // the groups sorted by their span; non-participating groups sort first as (-1, -1)
        let mut spans: Vec<(usize, usize)> = (1..=m.groups()).filter_map(|g| m.span(g)).collect();
        spans.sort();
        if let Some(&(a, b)) = spans.first() {
            self.push(start, t::Keyword(), start, a);
            self.push(a, t::NumberInteger(), a, b);
            if b != end {
                self.push(b, t::Keyword(), b, end);
            }
        } else {
            self.push(start, t::Keyword(), start, end);
        }
        Ok(end)
    }

    fn lineno(&mut self, start: usize) -> R<usize> {
        let mut end = start;
        while !self.numbers.contains(&self.at(end)?) {
            end += 1;
        }
        self.push(start, t::Punctuation(), start, start + 1);
        self.push(start + 1, t::Text(), start + 1, end);
        let Some(m) = self.linenos.match_at(self.text, end, usize::MAX) else {
            return Err(Fail::Assertion);
        };
        let (ms, me) = (m.start(), m.end());
        if self.at(me)? != ')' as u32 {
            return Err(Fail::Assertion);
        }
        self.push(ms, t::NumberInteger(), ms, me);
        self.push(me, t::Punctuation(), me, me + 1);
        Ok(me + 1)
    }

    fn error_till_line_end(&mut self, start: usize) -> usize {
        let mut end = start;
        while end < self.text.len() && self.text[end] != 0x0A {
            end += 1;
        }
        let end = end.min(self.text.len()).max(start);
        if end != start {
            self.push(start, t::Error(), start, end);
        }
        // whitespace() without `required` cannot fail
        self.whitespace(end, false).unwrap_or(end)
    }

    /// One pass of the body of the main loop; `Err(Index)` is the `except IndexError` branch.
    fn step(&mut self, start: &mut usize, end: &mut usize, orig: &mut Option<usize>) -> R<()> {
        while self.numbers.contains(&self.at(*end)?) {
            *end += 1;
        }
        if *end != *start {
            self.push(*start, t::NumberInteger(), *start, *end);
            *orig = Some(self.cur.len());
            match self.whitespace(*end, true) {
                Ok(x) => {
                    *start = x;
                    *end = x;
                }
                Err(_) => {
                    self.cur.truncate(orig.unwrap());
                    let x = self.error_till_line_end(*end);
                    *start = x;
                    *end = x;
                    return Ok(());
                }
            }
        }
        if let Some(m) = self.comment.match_at(self.text, *start, usize::MAX) {
            let me = m.end();
            self.push(*start, t::Comment(), *start, me);
            let x = self.error_till_line_end(me);
            *start = x;
            *end = x;
            return Ok(());
        }
        let c = self.at(*start)?;
        if c == '[' as u32 || c == ']' as u32 {
            self.push(*start, t::Keyword(), *start, *start + 1);
            *start += 1;
            *end += 1;
        } else {
            *orig = Some(self.cur.len());
            self.depth = 0;
            match self.formula(*start) {
                Ok(x) => {
                    *start = x;
                    *end = x;
                }
                Err(Fail::Index) => return Err(Fail::Index),
                Err(_) => {
                    self.cur.truncate(orig.unwrap());
                    while !self.whitespace.contains(&self.at(*end)?) {
                        *end += 1;
                    }
                    self.push(*start, t::Error(), *start, *end);
                    *start = *end;
                }
            }
        }
        *orig = Some(self.cur.len());
        match self.whitespace(*end, true) {
            Ok(x) => {
                *start = x;
                *end = x;
            }
            Err(_) => {
                self.cur.truncate(orig.unwrap());
                let x = self.error_till_line_end(*start);
                *start = x;
                *end = x;
                return Ok(());
            }
        }
        *orig = Some(self.cur.len());
        match self.rule(*start) {
            Ok(x) => {
                *start = x;
                *end = x;
            }
            Err(Fail::Index) => return Err(Fail::Index),
            Err(_) => {
                self.cur.truncate(orig.unwrap());
                let x = self.error_till_line_end(*start);
                *start = x;
                *end = x;
                return Ok(());
            }
        }
        let x = self.whitespace(*end, false)?;
        *start = x;
        *end = x;
        if self.at(*start)? == '(' as u32 {
            *orig = Some(self.cur.len());
            match self.lineno(*start) {
                Ok(x) => {
                    *start = x;
                    *end = x;
                }
                Err(Fail::Index) => return Err(Fail::Index),
                Err(_) => {
                    self.cur.truncate(orig.unwrap());
                    let x = self.error_till_line_end(*start);
                    *start = x;
                    *end = x;
                    return Ok(());
                }
            }
            let x = self.whitespace(*start, false)?;
            *start = x;
            *end = x;
        }
        Ok(())
    }
}

pub fn tnt(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let set = |name: &str| -> Result<HashSet<u32>> { Ok(chars(attr_set(lexer, name)?)) };
    let mut lx = Tnt {
        text,
        cur: Vec::new(),
        depth: 0,
        logic: set("LOGIC")?,
        operators: set("OPERATORS")?,
        variables: set("VARIABLES")?,
        primes: set("PRIMES")?,
        negators: set("NEGATORS")?,
        quantifiers: set("QUANTIFIERS")?,
        numbers: set("NUMBERS")?,
        whitespace: set("WHITESPACE")?,
        rules: attr_regex(lexer, "RULES")?,
        linenos: attr_regex(lexer, "LINENOS")?,
        comment: attr_regex(lexer, "COMMENT")?,
    };
    let mut start = lx.whitespace(0, false).unwrap_or(0);
    let mut end = start;
    // `orig` is a local of the Python method and keeps its value from one pass to the next
    let mut orig: Option<usize> = None;
    while start <= end && end < text.len() {
        if let Err(Fail::Index) = lx.step(&mut start, &mut end, &mut orig) {
            if let Some(o) = orig {
                lx.cur.truncate(o);
            }
            let x = lx.error_till_line_end(start);
            start = x;
            end = x;
        }
    }
    Ok(lx.cur)
}
