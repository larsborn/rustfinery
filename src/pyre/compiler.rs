//! The compiler: turns the intermediate form into a program for the matcher.
//!
//! This follows CPython's `re._compiler`. The choice of the operator for a repeat (the
//! single-character forms versus the general form) is the same as in CPython, because the
//! operators treat capture groups differently when they backtrack. Character tests are
//! compiled to 256-entry tables, which is possible because subjects are byte strings.

use std::collections::HashMap;

use indexmap::IndexMap;

use super::parser::{
    getwidth, parse, At, Node, RepeatKind, SetItem, FLAG_DOTALL, FLAG_IGNORECASE, FLAG_LOCALE,
    FLAG_MULTILINE, FLAG_UNICODE, MAXWIDTH, TYPE_FLAGS_MASK,
};
use crate::error::{Error, Result};

const MAXCODE: u128 = u32::MAX as u128;

pub(crate) type ByteSet = [bool; 256];

/// A test for a single byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Single {
    /// Any byte except a line feed.
    Any,
    /// Any byte.
    AnyAll,
    Lit(u8),
    Set(u32),
}

/// An instruction of the matcher. Program counters are indices into `Program::code`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Inst {
    Fail,
    Success,
    Any,
    AnyAll,
    Lit(u8),
    Set(u32),
    At(At),
    Mark(u32),
    Jump(u32),
    /// An alternation; the argument indexes `Program::branches`. Every alternative ends with a
    /// jump behind the last alternative.
    Branch(u32),
    /// Greedy repeat of a single-byte test; the tail follows.
    RepeatOne { min: u32, max: u32, single: Single },
    MinRepeatOne { min: u32, max: u32, single: Single },
    PossessiveRepeatOne { min: u32, max: u32, single: Single },
    /// General repeat: the body follows and ends in the `MaxUntil` or `MinUntil` at `until`.
    Repeat { min: u32, max: u32, until: u32 },
    MaxUntil,
    MinUntil,
    /// Possessive repeat: the body follows and ends in a `Success`; the tail starts at `next`.
    PossessiveRepeat { min: u32, max: u32, next: u32 },
    /// Atomic group: the body follows and ends in a `Success`; the tail starts at `next`.
    AtomicGroup { next: u32 },
    GroupRef(u32),
    GroupRefIgnore(u32),
    /// Continues with the next instruction if the group has matched, else at `no`.
    GroupRefExists { group: u32, no: u32 },
    /// Lookaround: the body follows and ends in a `Success`; `back` is the width of a lookbehind.
    Assert { back: u32, next: u32 },
    AssertNot { back: u32, next: u32 },
}

pub(crate) struct Program {
    pub code: Vec<Inst>,
    pub sets: Vec<ByteSet>,
    pub branches: Vec<Vec<u32>>,
    /// For every `RepeatOne` instruction, a set that the byte behind the repeat has to be in
    /// for the tail to match, or `u32::MAX`.
    pub tails: Vec<u32>,
    /// The number of capture groups.
    pub groups: usize,
    pub groupindex: IndexMap<String, u32>,
    /// The flags of the pattern, including the global inline flags.
    pub flags: u32,
    /// The minimal width of a match, capped like in the info block of CPython.
    pub min_width: usize,
    /// Bytes that every match starts with.
    pub prefix: Vec<u8>,
    /// The set of bytes that a match can start with, if the pattern cannot match the empty
    /// string and the set is not trivial.
    pub first: Option<u32>,
    /// Whether the pattern starts with `^` (without MULTILINE) or `\A`.
    pub anchored: bool,
}

fn iscased(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

fn combine_flags(flags: u32, add_flags: u32, del_flags: u32) -> u32 {
    let mut flags = flags;
    if add_flags & TYPE_FLAGS_MASK != 0 {
        flags &= !TYPE_FLAGS_MASK;
    }
    (flags | add_flags) & !del_flags
}

/// The operator for a repeat is the single-character one if the repeated item is "simple".
fn simple(p: &[Node]) -> bool {
    if p.len() != 1 {
        return false;
    }
    match &p[0] {
        Node::Subpattern { group, p, .. } => group.is_none() && simple(p),
        Node::Literal(_) | Node::NotLiteral(_) | Node::Any | Node::In(_) => true,
        _ => false,
    }
}

fn literal_set(c: u8, ignorecase: bool, negate: bool) -> ByteSet {
    let mut set = [negate; 256];
    set[c as usize] = !negate;
    if ignorecase && iscased(c) {
        set[c.to_ascii_lowercase() as usize] = !negate;
        set[c.to_ascii_uppercase() as usize] = !negate;
    }
    set
}

fn class_set(items: &[SetItem], ignorecase: bool) -> ByteSet {
    // With IGNORECASE, the members of the set are converted to lower case when the pattern
    // is compiled, and the byte under test is converted to lower case when matching.
    let mut members = [false; 256];
    let mut negate = false;
    for item in items {
        match item {
            SetItem::Negate => negate = true,
            SetItem::Literal(c) => {
                let c = if ignorecase { c.to_ascii_lowercase() } else { *c };
                members[c as usize] = true;
            }
            SetItem::Range(lo, hi) => {
                for c in *lo..=*hi {
                    let c = if ignorecase { c.to_ascii_lowercase() } else { c };
                    members[c as usize] = true;
                }
            }
            SetItem::Category(_) => {}
        }
    }
    let mut set = [false; 256];
    for b in 0..=255u8 {
        let t = if ignorecase { b.to_ascii_lowercase() } else { b };
        let hit = members[t as usize]
            || items.iter().any(|item| match item {
                SetItem::Category(category) => category.matches(t),
                _ => false,
            });
        set[b as usize] = hit != negate;
    }
    set
}

struct Compiler<'a> {
    code: Vec<Inst>,
    sets: Vec<ByteSet>,
    set_ids: HashMap<Vec<bool>, u32>,
    branches: Vec<Vec<u32>>,
    groupwidths: &'a [Option<(u128, u128)>],
}

impl<'a> Compiler<'a> {
    fn set(&mut self, set: ByteSet) -> u32 {
        if let Some(id) = self.set_ids.get(&set[..]) {
            return *id;
        }
        let id = self.sets.len() as u32;
        self.sets.push(set);
        self.set_ids.insert(set.to_vec(), id);
        id
    }

    fn pc(&self) -> u32 {
        self.code.len() as u32
    }

    /// The single-byte test of a node, if it is one.
    fn single(&mut self, node: &Node, flags: u32) -> Option<Single> {
        let ignorecase = flags & FLAG_IGNORECASE != 0;
        Some(match node {
            Node::Literal(c) => {
                if ignorecase && iscased(*c) {
                    Single::Set(self.set(literal_set(*c, true, false)))
                } else {
                    Single::Lit(*c)
                }
            }
            Node::NotLiteral(c) => Single::Set(self.set(literal_set(*c, ignorecase, true))),
            Node::In(items) => Single::Set(self.set(class_set(items, ignorecase))),
            Node::Any => {
                if flags & FLAG_DOTALL != 0 {
                    Single::AnyAll
                } else {
                    Single::Any
                }
            }
            _ => return None,
        })
    }

    fn simple_single(&mut self, p: &[Node], flags: u32) -> Single {
        match &p[0] {
            Node::Subpattern { add_flags, del_flags, p, .. } => {
                self.simple_single(p, combine_flags(flags, *add_flags, *del_flags))
            }
            node => self.single(node, flags).expect("a simple item is a single-byte test"),
        }
    }

    fn compile(&mut self, pattern: &[Node], flags: u32) -> Result<()> {
        if flags & FLAG_LOCALE != 0 {
            return Err(Error::NotImplemented(
                "the LOCALE flag is not supported in regular expressions".into(),
            ));
        }
        for node in pattern {
            match node {
                Node::Literal(_) | Node::NotLiteral(_) | Node::In(_) | Node::Any => {
                    let inst = match self.single(node, flags).unwrap() {
                        Single::Any => Inst::Any,
                        Single::AnyAll => Inst::AnyAll,
                        Single::Lit(c) => Inst::Lit(c),
                        Single::Set(id) => Inst::Set(id),
                    };
                    self.code.push(inst);
                }
                Node::Repeat { kind, min, max, item } => {
                    let (min, max) = (*min, *max);
                    if simple(item) {
                        let single = self.simple_single(item, flags);
                        self.code.push(match kind {
                            RepeatKind::Max => Inst::RepeatOne { min, max, single },
                            RepeatKind::Min => Inst::MinRepeatOne { min, max, single },
                            RepeatKind::Possessive => {
                                Inst::PossessiveRepeatOne { min, max, single }
                            }
                        });
                    } else if *kind == RepeatKind::Possessive {
                        let at = self.code.len();
                        self.code.push(Inst::Fail);
                        self.compile(item, flags)?;
                        self.code.push(Inst::Success);
                        self.code[at] = Inst::PossessiveRepeat { min, max, next: self.pc() };
                    } else {
                        let at = self.code.len();
                        self.code.push(Inst::Fail);
                        self.compile(item, flags)?;
                        self.code[at] = Inst::Repeat { min, max, until: self.pc() };
                        self.code.push(match kind {
                            RepeatKind::Max => Inst::MaxUntil,
                            _ => Inst::MinUntil,
                        });
                    }
                }
                Node::Subpattern { group, add_flags, del_flags, p } => {
                    if let Some(group) = group {
                        self.code.push(Inst::Mark((group - 1) * 2));
                    }
                    self.compile(p, combine_flags(flags, *add_flags, *del_flags))?;
                    if let Some(group) = group {
                        self.code.push(Inst::Mark((group - 1) * 2 + 1));
                    }
                }
                Node::Atomic(p) => {
                    let at = self.code.len();
                    self.code.push(Inst::Fail);
                    self.compile(p, flags)?;
                    self.code.push(Inst::Success);
                    self.code[at] = Inst::AtomicGroup { next: self.pc() };
                }
                Node::Failure => self.code.push(Inst::Fail),
                Node::Assert { behind, p } | Node::AssertNot { behind, p } => {
                    let back = if *behind {
                        let (lo, hi) = getwidth(p, self.groupwidths);
                        if lo > MAXCODE {
                            return Err(Error::Value("looks too much behind".into()));
                        }
                        if lo != hi {
                            return Err(Error::Value(
                                "look-behind requires fixed-width pattern".into(),
                            ));
                        }
                        lo as u32
                    } else {
                        0
                    };
                    let at = self.code.len();
                    self.code.push(Inst::Fail);
                    self.compile(p, flags)?;
                    self.code.push(Inst::Success);
                    let next = self.pc();
                    self.code[at] = match node {
                        Node::Assert { .. } => Inst::Assert { back, next },
                        _ => Inst::AssertNot { back, next },
                    };
                }
                Node::At(at) => {
                    let at = if flags & FLAG_MULTILINE != 0 {
                        match at {
                            At::Beginning => At::BeginningLine,
                            At::End => At::EndLine,
                            other => *other,
                        }
                    } else {
                        *at
                    };
                    self.code.push(Inst::At(at));
                }
                Node::Branch(items) => {
                    let id = self.branches.len();
                    self.branches.push(Vec::new());
                    self.code.push(Inst::Branch(id as u32));
                    let mut starts = Vec::with_capacity(items.len());
                    let mut tails = Vec::with_capacity(items.len());
                    for item in items {
                        starts.push(self.pc());
                        self.compile(item, flags)?;
                        tails.push(self.code.len());
                        self.code.push(Inst::Fail);
                    }
                    let end = self.pc();
                    for tail in tails {
                        self.code[tail] = Inst::Jump(end);
                    }
                    self.branches[id] = starts;
                }
                Node::GroupRef(group) => {
                    self.code.push(if flags & FLAG_IGNORECASE != 0 {
                        Inst::GroupRefIgnore(group - 1)
                    } else {
                        Inst::GroupRef(group - 1)
                    });
                }
                Node::GroupRefExists { group, yes, no } => {
                    let at = self.code.len();
                    self.code.push(Inst::Fail);
                    self.compile(yes, flags)?;
                    let target = match no {
                        Some(no) if !no.is_empty() => {
                            let skip = self.code.len();
                            self.code.push(Inst::Fail);
                            let target = self.pc();
                            self.compile(no, flags)?;
                            self.code[skip] = Inst::Jump(self.pc());
                            target
                        }
                        _ => self.pc(),
                    };
                    self.code[at] = Inst::GroupRefExists { group: group - 1, no: target };
                }
            }
        }
        Ok(())
    }

    /// Adds the bytes that a match of the sequence can start with to `set`, and returns
    /// whether the sequence can match without consuming anything. Zero-width assertions are
    /// ignored, which makes the set larger than necessary but never too small.
    fn first(&mut self, pattern: &[Node], flags: u32, set: &mut ByteSet) -> bool {
        for node in pattern {
            let nullable = match node {
                Node::Literal(_) | Node::NotLiteral(_) | Node::In(_) | Node::Any => {
                    match self.single(node, flags).unwrap() {
                        Single::AnyAll => set.fill(true),
                        Single::Any => {
                            let newline = set[b'\n' as usize];
                            set.fill(true);
                            set[b'\n' as usize] = newline;
                        }
                        Single::Lit(c) => set[c as usize] = true,
                        Single::Set(id) => union(set, &self.sets[id as usize]),
                    }
                    false
                }
                Node::At(_) | Node::Assert { .. } | Node::AssertNot { .. } | Node::Failure => true,
                Node::Branch(items) => {
                    let mut nullable = false;
                    for item in items {
                        nullable |= self.first(item, flags, set);
                    }
                    nullable
                }
                Node::Repeat { min, item, .. } => self.first(item, flags, set) || *min == 0,
                Node::Subpattern { add_flags, del_flags, p, .. } => {
                    self.first(p, combine_flags(flags, *add_flags, *del_flags), set)
                }
                Node::Atomic(p) => self.first(p, flags, set),
                Node::GroupRef(_) => {
                    set.fill(true);
                    true
                }
                Node::GroupRefExists { yes, no, .. } => {
                    let nullable = self.first(yes, flags, set);
                    match no {
                        Some(no) => self.first(no, flags, set) || nullable,
                        None => true,
                    }
                }
            };
            if !nullable {
                return false;
            }
        }
        true
    }
}

fn union(set: &mut ByteSet, other: &ByteSet) {
    for (a, b) in set.iter_mut().zip(other.iter()) {
        *a |= *b;
    }
}

/// The bytes that every match starts with: the leading literals of the pattern that are not
/// subject to case folding.
fn literal_prefix(pattern: &[Node], flags: u32, prefix: &mut Vec<u8>) -> bool {
    for node in pattern {
        match node {
            Node::Literal(c) => {
                if flags & FLAG_IGNORECASE != 0 && iscased(*c) {
                    return false;
                }
                prefix.push(*c);
            }
            Node::Subpattern { add_flags, del_flags, p, .. } => {
                let flags = combine_flags(flags, *add_flags, *del_flags);
                if !literal_prefix(p, flags, prefix) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

pub(crate) fn compile(pattern: &[u8], flags: u32) -> Result<Program> {
    let (p, state) = parse(pattern, flags)?;
    let flags = state.flags | flags;
    if flags & FLAG_UNICODE != 0 {
        return Err(Error::Value("cannot use UNICODE flag with a bytes pattern".into()));
    }
    let mut compiler = Compiler {
        code: Vec::new(),
        sets: Vec::new(),
        set_ids: HashMap::new(),
        branches: Vec::new(),
        groupwidths: &state.groupwidths,
    };
    compiler.compile(&p, flags)?;
    compiler.code.push(Inst::Success);

    let (lo, _) = getwidth(&p, &state.groupwidths);
    debug_assert!(lo <= MAXWIDTH);
    let min_width = lo.min(MAXCODE) as usize;
    let mut prefix = Vec::new();
    let mut first = None;
    if lo > 0 {
        literal_prefix(&p, flags, &mut prefix);
        if prefix.is_empty() {
            let mut set = [false; 256];
            let nullable = compiler.first(&p, flags, &mut set);
            if !nullable && set.iter().any(|b| !*b) {
                first = Some(compiler.set(set));
            }
        }
    }
    // For a greedy single-byte repeat, the set of bytes that its tail can start with, if the
    // tail fails right away on any other byte without touching the capture groups.
    let mut tails = vec![u32::MAX; compiler.code.len()];
    for pc in 0..compiler.code.len() {
        if !matches!(compiler.code[pc], Inst::RepeatOne { .. }) {
            continue;
        }
        tails[pc] = match compiler.code[pc + 1] {
            Inst::Set(id) => id,
            Inst::Branch(id) => {
                let mut set = [false; 256];
                let mut known = true;
                for start in &compiler.branches[id as usize] {
                    match compiler.code[*start as usize] {
                        Inst::Lit(c) => set[c as usize] = true,
                        Inst::Set(id) => union(&mut set, &compiler.sets[id as usize]),
                        _ => known = false,
                    }
                }
                if known {
                    compiler.set(set)
                } else {
                    u32::MAX
                }
            }
            _ => u32::MAX,
        };
    }
    let anchored = matches!(
        compiler.code.first(),
        Some(Inst::At(At::Beginning)) | Some(Inst::At(At::BeginningString))
    );
    Ok(Program {
        code: compiler.code,
        sets: compiler.sets,
        branches: compiler.branches,
        tails,
        groups: state.groupwidths.len() - 1,
        groupindex: state.groupdict,
        flags,
        min_width,
        prefix,
        first,
        anchored,
    })
}
