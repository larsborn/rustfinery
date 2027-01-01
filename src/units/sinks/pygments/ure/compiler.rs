//! The compiler: turns the intermediate form into a program for the matcher.
//!
//! Adapted from `crate::pyre` for str patterns. Character sets follow `_optimize_charset` of
//! CPython's `re._compiler`: with IGNORECASE, the members are folded to lower case when the
//! pattern is compiled and the character under test is folded when matching, but only if the
//! set contains a cased character; members outside the Basic Multilingual Plane become the
//! `RANGE_UNI_IGNORE` items of the original.

use std::collections::HashMap;

use indexmap::IndexMap;

use super::parser::{
    getwidth, parse, At, Category, Node, RepeatKind, SetItem, FLAG_ASCII, FLAG_DOTALL,
    FLAG_IGNORECASE, FLAG_LOCALE, FLAG_MULTILINE, MAXWIDTH, TYPE_FLAGS_MASK,
};
use super::uni;
use crate::error::{Error, Result};

const MAXCODE: u128 = u32::MAX as u128;

/// How the character under test is folded before it is tested against a set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Fold {
    None,
    Ascii,
    Unicode,
}

fn ascii_lower(c: u32) -> u32 {
    if c < 128 {
        (c as u8).to_ascii_lowercase() as u32
    } else {
        c
    }
}

fn ascii_iscased(c: u32) -> bool {
    c < 128 && (c as u8).is_ascii_alphabetic()
}

impl Fold {
    #[inline]
    pub(crate) fn apply(self, c: u32) -> u32 {
        match self {
            Fold::None => c,
            Fold::Ascii => ascii_lower(c),
            Fold::Unicode => uni::lower(c),
        }
    }
}

/// A set of characters.
#[derive(Clone, Debug)]
pub(crate) struct CharSet {
    /// The answer for the characters below 256.
    low: [bool; 256],
    fold: Fold,
    negate: bool,
    /// Sorted, disjoint ranges of members (of the folded character).
    ranges: Vec<(u32, u32)>,
    /// `RANGE_UNI_IGNORE`: also matches if the upper case of the folded character is inside.
    uni_ranges: Vec<(u32, u32)>,
    /// Categories with the flag that selects the ASCII variant.
    cats: Vec<(Category, bool)>,
}

impl CharSet {
    fn build(
        members: Vec<(u32, u32)>,
        uni_ranges: Vec<(u32, u32)>,
        cats: Vec<(Category, bool)>,
        fold: Fold,
        negate: bool,
    ) -> CharSet {
        let mut members = members;
        members.sort_unstable();
        let mut ranges: Vec<(u32, u32)> = Vec::with_capacity(members.len());
        for (lo, hi) in members {
            match ranges.last_mut() {
                Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
                _ => ranges.push((lo, hi)),
            }
        }
        let mut set = CharSet { low: [false; 256], fold, negate, ranges, uni_ranges, cats };
        for c in 0..256u32 {
            set.low[c as usize] = set.slow(c);
        }
        set
    }

    fn slow(&self, c: u32) -> bool {
        let t = self.fold.apply(c);
        let ranges = &self.ranges;
        let hit = match ranges.binary_search_by(|&(lo, _)| lo.cmp(&t)) {
            Ok(_) => true,
            Err(0) => false,
            Err(i) => t <= ranges[i - 1].1,
        } || self.uni_ranges.iter().any(|&(lo, hi)| {
            (lo..=hi).contains(&t) || (lo..=hi).contains(&uni::upper(t))
        }) || self.cats.iter().any(|&(cat, ascii)| cat.matches(t, ascii));
        hit != self.negate
    }

    #[inline]
    pub(crate) fn contains(&self, c: u32) -> bool {
        if c < 256 {
            self.low[c as usize]
        } else {
            self.slow(c)
        }
    }

    fn key(&self) -> String {
        format!("{:?}", (self.fold, self.negate, &self.ranges, &self.uni_ranges, &self.cats))
    }
}

/// A test for a single character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Single {
    /// Any character except a line feed.
    Any,
    /// Any character.
    AnyAll,
    Lit(u32),
    Set(u32),
}

/// An instruction of the matcher. Program counters are indices into `Program::code`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Inst {
    Fail,
    Success,
    Any,
    AnyAll,
    Lit(u32),
    Set(u32),
    At(At),
    Mark(u32),
    Jump(u32),
    /// An alternation; the argument indexes `Program::branches`. Every alternative ends with a
    /// jump behind the last alternative.
    Branch(u32),
    /// Greedy repeat of a single-character test; the tail follows.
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
    GroupRefIgnore(u32, Fold),
    /// Continues with the next instruction if the group has matched, else at `no`.
    GroupRefExists { group: u32, no: u32 },
    /// Lookaround: the body follows and ends in a `Success`; `back` is the width of a lookbehind.
    Assert { back: u32, next: u32 },
    AssertNot { back: u32, next: u32 },
}

pub(crate) struct Program {
    pub code: Vec<Inst>,
    pub sets: Vec<CharSet>,
    pub branches: Vec<Vec<u32>>,
    /// For every `RepeatOne` instruction, a set that the character behind the repeat has to be
    /// in for the tail to match, or `u32::MAX`.
    pub tails: Vec<u32>,
    /// The number of capture groups.
    pub groups: usize,
    pub groupindex: IndexMap<String, u32>,
    /// The flags of the pattern, including the global inline flags.
    pub flags: u32,
    /// The minimal width of a match, capped like in the info block of CPython.
    pub min_width: usize,
    /// Characters that every match starts with.
    pub prefix: Vec<u32>,
    /// Whether the pattern starts with `^` (without MULTILINE) or `\A`.
    pub anchored: bool,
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

fn iscased(c: u32, flags: u32) -> bool {
    if flags & FLAG_ASCII != 0 {
        ascii_iscased(c)
    } else {
        uni::is_cased(c)
    }
}

fn fold_of(flags: u32) -> Fold {
    if flags & FLAG_ASCII != 0 {
        Fold::Ascii
    } else {
        Fold::Unicode
    }
}

/// The set for a literal that is subject to case folding, or for a negated literal.
fn literal_set(c: u32, flags: u32, negate: bool) -> CharSet {
    let ignorecase = flags & FLAG_IGNORECASE != 0;
    if !ignorecase || !iscased(c, flags) {
        return CharSet::build(vec![(c, c)], Vec::new(), Vec::new(), Fold::None, negate);
    }
    let fold = fold_of(flags);
    let lo = fold.apply(c);
    let mut members = vec![(lo, lo)];
    if fold == Fold::Unicode {
        if let Some(fixes) = uni::extra_cases(lo) {
            members.extend(fixes.iter().map(|k| (*k, *k)));
        }
    }
    CharSet::build(members, Vec::new(), Vec::new(), fold, negate)
}

fn class_set(items: &[SetItem], flags: u32) -> CharSet {
    let ignorecase = flags & FLAG_IGNORECASE != 0;
    let ascii = flags & FLAG_ASCII != 0;
    let fold = if ignorecase { fold_of(flags) } else { Fold::None };
    let fixes = ignorecase && !ascii;
    let mut members: Vec<(u32, u32)> = Vec::new();
    let mut uni_ranges = Vec::new();
    let mut cats = Vec::new();
    let mut negate = false;
    let mut hascased = false;
    let add = |members: &mut Vec<(u32, u32)>, c: u32| {
        members.push((c, c));
        if fixes {
            if let Some(more) = uni::extra_cases(c) {
                members.extend(more.iter().map(|k| (*k, *k)));
            }
        }
    };
    for item in items {
        match *item {
            SetItem::Negate => negate = true,
            SetItem::Literal(c) => {
                if ignorecase {
                    let lo = fold.apply(c);
                    if lo > 0xFFFF {
                        hascased = true;
                        members.push((lo, lo));
                    } else {
                        add(&mut members, lo);
                        if iscased(lo, flags) {
                            hascased = true;
                        }
                    }
                } else {
                    members.push((c, c));
                }
            }
            SetItem::Range(lo, hi) => {
                if ignorecase {
                    for c in lo..=hi.min(0xFFFF) {
                        add(&mut members, fold.apply(c));
                    }
                    if hi > 0xFFFF {
                        hascased = true;
                        uni_ranges.push((lo, hi));
                    } else if !hascased {
                        hascased = (lo..=hi).any(|c| iscased(c, flags));
                    }
                } else {
                    members.push((lo, hi));
                }
            }
            SetItem::Category(cat) => cats.push((cat, ascii)),
        }
    }
    let fold = if ignorecase && hascased { fold } else { Fold::None };
    CharSet::build(members, uni_ranges, cats, fold, negate)
}

struct Compiler<'a> {
    code: Vec<Inst>,
    sets: Vec<CharSet>,
    set_ids: HashMap<String, u32>,
    branches: Vec<Vec<u32>>,
    groupwidths: &'a [Option<(u128, u128)>],
}

impl<'a> Compiler<'a> {
    fn set(&mut self, set: CharSet) -> u32 {
        let key = set.key();
        if let Some(id) = self.set_ids.get(&key) {
            return *id;
        }
        let id = self.sets.len() as u32;
        self.sets.push(set);
        self.set_ids.insert(key, id);
        id
    }

    fn pc(&self) -> u32 {
        self.code.len() as u32
    }

    /// The single-character test of a node, if it is one.
    fn single(&mut self, node: &Node, flags: u32) -> Option<Single> {
        let ignorecase = flags & FLAG_IGNORECASE != 0;
        Some(match node {
            Node::Literal(c) => {
                if ignorecase && iscased(*c, flags) {
                    Single::Set(self.set(literal_set(*c, flags, false)))
                } else {
                    Single::Lit(*c)
                }
            }
            Node::NotLiteral(c) => Single::Set(self.set(literal_set(*c, flags, true))),
            Node::In(items) => Single::Set(self.set(class_set(items, flags))),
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
            node => self.single(node, flags).expect("a simple item is a single-character test"),
        }
    }

    fn compile(&mut self, pattern: &[Node], flags: u32) -> Result<()> {
        if flags & FLAG_LOCALE != 0 {
            return Err(Error::Value("cannot use LOCALE flag with a str pattern".into()));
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
                    let mut at = if flags & FLAG_MULTILINE != 0 {
                        match at {
                            At::Beginning => At::BeginningLine,
                            At::End => At::EndLine,
                            other => *other,
                        }
                    } else {
                        *at
                    };
                    if flags & FLAG_ASCII == 0 {
                        at = match at {
                            At::Boundary => At::UniBoundary,
                            At::NonBoundary => At::UniNonBoundary,
                            other => other,
                        };
                    }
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
                        Inst::GroupRefIgnore(group - 1, fold_of(flags))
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
}

/// The characters that every match starts with: the leading literals of the pattern that are
/// not subject to case folding.
fn literal_prefix(pattern: &[Node], flags: u32, prefix: &mut Vec<u32>) -> bool {
    for node in pattern {
        match node {
            Node::Literal(c) => {
                if flags & FLAG_IGNORECASE != 0 && iscased(*c, flags) {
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

pub(crate) fn compile(pattern: &[u32], flags: u32) -> Result<Program> {
    let (p, state) = parse(pattern, flags)?;
    let flags = state.flags | flags;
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
    if lo > 0 {
        literal_prefix(&p, flags, &mut prefix);
    }
    // For a greedy single-character repeat, the set of characters that its tail can start
    // with, if the tail fails right away on any other character.
    let mut tails = vec![u32::MAX; compiler.code.len()];
    for pc in 0..compiler.code.len() {
        if !matches!(compiler.code[pc], Inst::RepeatOne { .. }) {
            continue;
        }
        if let Inst::Set(id) = compiler.code[pc + 1] {
            tails[pc] = id;
        }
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
        anchored,
    })
}
