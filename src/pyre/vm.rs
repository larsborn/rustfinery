//! The matcher: a port of `SRE(match)` and `SRE(search)` from CPython's `Modules/_sre/sre_lib.h`.
//!
//! Like the original, this is a backtracking matcher that keeps its contexts on an explicit
//! stack, so the depth of the backtracking is limited by memory only. The bookkeeping for
//! capture groups (`marks`, `lastmark`, `lastindex` and when they are saved and restored) is
//! reproduced operation by operation, because it determines what groups contain after
//! backtracking, including the cases where the result is surprising.

use super::compiler::{Inst, Program, Single};
use super::parser::{is_word, At, MAXREPEAT};

/// The value of a mark that is not set, and the null pointer of the original.
pub(crate) const NULLP: usize = usize::MAX;
const NOREP: u32 = u32::MAX;

/// The state of a repeat that is not a single-byte repeat.
#[derive(Clone, Copy)]
struct Rep {
    count: isize,
    /// The index of the `Repeat` instruction.
    pattern: u32,
    last_ptr: usize,
    prev: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Jump {
    None,
    MaxUntil1,
    MaxUntil2,
    MaxUntil3,
    MinUntil1,
    MinUntil2,
    MinUntil3,
    Repeat,
    RepeatOne,
    MinRepeatOne,
    Branch,
    Assert,
    AssertNot,
    PossRepeat1,
    PossRepeat2,
    AtomicGroup,
}

/// A matching context; what the original keeps in `SRE(match_context)`.
#[derive(Clone, Copy)]
struct Ctx {
    count: isize,
    ptr: usize,
    /// The saved `last_ptr` of the repeat.
    saved: usize,
    rep: u32,
    pc: u32,
    lastmark: i32,
    lastindex: i32,
    jump: Jump,
    toplevel: bool,
}

impl Ctx {
    fn new(jump: Jump, toplevel: bool) -> Ctx {
        Ctx {
            count: 0,
            ptr: 0,
            saved: NULLP,
            rep: NOREP,
            pc: 0,
            lastmark: -1,
            lastindex: -1,
            jump,
            toplevel,
        }
    }
}

/// Where to continue; this replaces the labels of the original.
enum Go {
    Dispatch,
    Return,
    BranchTry,
    RepeatOneTry,
    MinRepeatOneTry,
    MaxUntilTail,
    PossRepeat1,
    PossRepeat2,
    PossRepeatEnd,
}

/// The position of the first occurrence of a byte; examines eight bytes at a time.
fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let pattern = LO * needle as u64;
    let mut chunks = haystack.chunks_exact(8);
    let mut offset = 0;
    for chunk in &mut chunks {
        let word = u64::from_le_bytes(chunk.try_into().unwrap()) ^ pattern;
        // the lowest bit that is set marks the first byte of the word that is zero
        let zero = word.wrapping_sub(LO) & !word & HI;
        if zero != 0 {
            return Some(offset + (zero.trailing_zeros() / 8) as usize);
        }
        offset += 8;
    }
    chunks.remainder().iter().position(|b| *b == needle).map(|k| offset + k)
}

pub(crate) struct State<'p, 's> {
    prog: &'p Program,
    subj: &'s [u8],
    /// Where the current match starts.
    pub start: usize,
    /// Where the matcher is; the end of the match after a success.
    pub ptr: usize,
    /// The end of the subject for the matcher.
    pub end: usize,
    pub marks: Vec<usize>,
    pub lastmark: i32,
    pub lastindex: i32,
    pub match_all: bool,
    pub must_advance: bool,
    repeat: u32,
    reps: Vec<Rep>,
    free: Vec<u32>,
    stack: Vec<Ctx>,
    mstack: Vec<usize>,
}

impl<'p, 's> State<'p, 's> {
    pub(crate) fn new(prog: &'p Program, subj: &'s [u8], pos: usize, endpos: usize) -> Self {
        let start = pos.min(subj.len());
        let end = endpos.min(subj.len());
        State {
            prog,
            subj,
            start,
            ptr: start,
            end,
            marks: vec![NULLP; prog.groups * 2],
            lastmark: -1,
            lastindex: -1,
            match_all: false,
            must_advance: false,
            repeat: NOREP,
            reps: Vec::new(),
            free: Vec::new(),
            stack: Vec::new(),
            mstack: Vec::new(),
        }
    }

    pub(crate) fn reset(&mut self) {
        self.lastmark = -1;
        self.lastindex = -1;
        self.repeat = NOREP;
        self.reps.clear();
        self.free.clear();
        self.stack.clear();
        self.mstack.clear();
    }

    /// The span of a group after a successful match.
    pub(crate) fn span(&self, group: usize) -> Option<(usize, usize)> {
        if group == 0 {
            return Some((self.start, self.ptr));
        }
        let j = (group - 1) * 2;
        if (j as i32) < self.lastmark && self.marks[j] != NULLP && self.marks[j + 1] != NULLP {
            Some((self.marks[j], self.marks[j + 1]))
        } else {
            None
        }
    }

    fn mark_push(&mut self, lastmark: i32) {
        if lastmark >= 0 {
            self.mstack.extend_from_slice(&self.marks[..=lastmark as usize]);
        }
    }

    fn mark_pop(&mut self, lastmark: i32) {
        if lastmark >= 0 {
            let n = lastmark as usize + 1;
            let at = self.mstack.len() - n;
            self.marks[..n].copy_from_slice(&self.mstack[at..]);
            self.mstack.truncate(at);
        }
    }

    fn mark_pop_keep(&mut self, lastmark: i32) {
        if lastmark >= 0 {
            let n = lastmark as usize + 1;
            let at = self.mstack.len() - n;
            self.marks[..n].copy_from_slice(&self.mstack[at..]);
        }
    }

    fn mark_pop_discard(&mut self, lastmark: i32) {
        if lastmark >= 0 {
            let at = self.mstack.len() - (lastmark as usize + 1);
            self.mstack.truncate(at);
        }
    }

    fn alloc_rep(&mut self, rep: Rep) -> u32 {
        match self.free.pop() {
            Some(id) => {
                self.reps[id as usize] = rep;
                id
            }
            None => {
                self.reps.push(rep);
                (self.reps.len() - 1) as u32
            }
        }
    }

    fn free_rep(&mut self, id: u32) {
        self.free.push(id);
    }

    #[inline]
    fn at(&self, ptr: usize, at: At) -> bool {
        let subj = self.subj;
        let end = self.end;
        match at {
            At::Beginning | At::BeginningString => ptr == 0,
            At::BeginningLine => ptr == 0 || subj[ptr - 1] == b'\n',
            At::End => (end.wrapping_sub(ptr) == 1 && subj[ptr] == b'\n') || ptr == end,
            At::EndLine => ptr == end || subj.get(ptr) == Some(&b'\n'),
            At::EndString => ptr == end,
            At::Boundary | At::NonBoundary => {
                if end == 0 {
                    return false;
                }
                let that = ptr > 0 && is_word(subj[ptr - 1]);
                let this = ptr < end && is_word(subj[ptr]);
                (this != that) == (at == At::Boundary)
            }
        }
    }

    /// How often a single-byte test matches at `ptr`, at most `maxcount` times.
    #[inline]
    fn count(&self, single: Single, ptr: usize, maxcount: u32) -> usize {
        let mut end = self.end;
        if ptr >= end {
            return 0;
        }
        if maxcount != MAXREPEAT && (maxcount as usize) < end - ptr {
            end = ptr + maxcount as usize;
        }
        let window = &self.subj[ptr..end];
        match single {
            Single::AnyAll => window.len(),
            Single::Any => window.iter().position(|b| *b == b'\n').unwrap_or(window.len()),
            Single::Lit(c) => window.iter().position(|b| *b != c).unwrap_or(window.len()),
            Single::Set(id) => {
                let set = &self.prog.sets[id as usize];
                window.iter().position(|b| !set[*b as usize]).unwrap_or(window.len())
            }
        }
    }

    /// Whether a group has matched, in the sense of a backreference.
    #[inline]
    fn group(&self, group: u32) -> Option<(usize, usize)> {
        let r = group as i32 * 2;
        if r >= self.lastmark {
            return None;
        }
        let p = self.marks[r as usize];
        let e = self.marks[r as usize + 1];
        if p == NULLP || e == NULLP || e < p {
            return None;
        }
        Some((p, e))
    }

    /// Matches the pattern at `self.ptr`. Returns whether it matched; the end of the match is
    /// in `self.ptr` then.
    pub(crate) fn exec(&mut self, toplevel: bool) -> bool {
        let prog = self.prog;
        let code: &[Inst] = &prog.code;
        let subj = self.subj;
        let end = self.end;
        self.stack.clear();
        self.stack.push(Ctx::new(Jump::None, toplevel));
        let mut pc: usize = 0;
        let mut ptr: usize = self.ptr;
        let mut ret = false;
        let mut go = Go::Dispatch;

        'main: loop {
            macro_rules! ctx {
                () => {{
                    let n = self.stack.len() - 1;
                    &mut self.stack[n]
                }};
            }
            // Matches the code at `$next` in a new context and continues behind `$jump`.
            macro_rules! call {
                ($jump:expr, $next:expr, $inherit:expr) => {{
                    let c = ctx!();
                    c.pc = pc as u32;
                    c.ptr = ptr;
                    let toplevel = $inherit && c.toplevel;
                    self.stack.push(Ctx::new($jump, toplevel));
                    pc = $next as usize;
                    ptr = self.ptr;
                    go = Go::Dispatch;
                    continue 'main;
                }};
            }
            macro_rules! fail {
                () => {{
                    ret = false;
                    go = Go::Return;
                    continue 'main;
                }};
            }
            macro_rules! succeed {
                () => {{
                    ret = true;
                    go = Go::Return;
                    continue 'main;
                }};
            }
            macro_rules! lastmark_save {
                () => {{
                    let (lastmark, lastindex) = (self.lastmark, self.lastindex);
                    let c = ctx!();
                    c.lastmark = lastmark;
                    c.lastindex = lastindex;
                    lastmark
                }};
            }
            macro_rules! lastmark_restore {
                () => {{
                    let c = ctx!();
                    let (lastmark, lastindex) = (c.lastmark, c.lastindex);
                    self.lastmark = lastmark;
                    self.lastindex = lastindex;
                }};
            }

            match go {
                Go::Dispatch => loop {
                    match code[pc] {
                        Inst::Mark(i) => {
                            let i = i as i32;
                            if i & 1 == 1 {
                                self.lastindex = i / 2 + 1;
                            }
                            if i > self.lastmark {
                                // the marks between the last valid one and this one have
                                // not been encountered
                                let mut j = self.lastmark + 1;
                                while j < i {
                                    self.marks[j as usize] = NULLP;
                                    j += 1;
                                }
                                self.lastmark = i;
                            }
                            self.marks[i as usize] = ptr;
                            pc += 1;
                        }
                        Inst::Lit(c) => {
                            if ptr >= end || subj[ptr] != c {
                                fail!();
                            }
                            pc += 1;
                            ptr += 1;
                        }
                        Inst::Set(id) => {
                            if ptr >= end || !prog.sets[id as usize][subj[ptr] as usize] {
                                fail!();
                            }
                            pc += 1;
                            ptr += 1;
                        }
                        Inst::Any => {
                            if ptr >= end || subj[ptr] == b'\n' {
                                fail!();
                            }
                            pc += 1;
                            ptr += 1;
                        }
                        Inst::AnyAll => {
                            if ptr >= end {
                                fail!();
                            }
                            pc += 1;
                            ptr += 1;
                        }
                        Inst::Success => {
                            let toplevel = ctx!().toplevel;
                            if toplevel
                                && ((self.match_all && ptr != self.end)
                                    || (self.must_advance && ptr == self.start))
                            {
                                fail!();
                            }
                            self.ptr = ptr;
                            succeed!();
                        }
                        Inst::Fail => fail!(),
                        Inst::At(at) => {
                            if !self.at(ptr, at) {
                                fail!();
                            }
                            pc += 1;
                        }
                        Inst::Jump(target) => pc = target as usize,
                        Inst::Branch(_) => {
                            let lastmark = lastmark_save!();
                            ctx!().count = 0;
                            if self.repeat != NOREP {
                                self.mark_push(lastmark);
                            }
                            go = Go::BranchTry;
                            continue 'main;
                        }
                        Inst::RepeatOne { min, max, single } => {
                            if (min as isize) > end as isize - ptr as isize {
                                fail!();
                            }
                            self.ptr = ptr;
                            let n = self.count(single, ptr, max);
                            ptr += n;
                            if n < min as usize {
                                fail!();
                            }
                            let must_advance = self.must_advance;
                            let start = self.start;
                            let c = ctx!();
                            c.count = n as isize;
                            if matches!(code[pc + 1], Inst::Success)
                                && ptr == end
                                && !(c.toplevel && must_advance && ptr == start)
                            {
                                // the tail is empty
                                self.ptr = ptr;
                                succeed!();
                            }
                            let lastmark = lastmark_save!();
                            if self.repeat != NOREP {
                                self.mark_push(lastmark);
                            }
                            go = Go::RepeatOneTry;
                            continue 'main;
                        }
                        Inst::MinRepeatOne { min, single, .. } => {
                            if (min as isize) > end as isize - ptr as isize {
                                fail!();
                            }
                            self.ptr = ptr;
                            let mut n = 0;
                            if min != 0 {
                                n = self.count(single, ptr, min);
                                if n < min as usize {
                                    fail!();
                                }
                                ptr += n;
                            }
                            let rejected = (self.match_all && ptr != end)
                                || (self.must_advance && ptr == self.start);
                            let c = ctx!();
                            c.count = n as isize;
                            if matches!(code[pc + 1], Inst::Success) && !(c.toplevel && rejected) {
                                // the tail is empty
                                self.ptr = ptr;
                                succeed!();
                            }
                            let lastmark = lastmark_save!();
                            if self.repeat != NOREP {
                                self.mark_push(lastmark);
                            }
                            go = Go::MinRepeatOneTry;
                            continue 'main;
                        }
                        Inst::PossessiveRepeatOne { min, max, single } => {
                            if (min as isize) > end as isize - ptr as isize {
                                fail!();
                            }
                            self.ptr = ptr;
                            let n = self.count(single, ptr, max);
                            ptr += n;
                            if n < min as usize {
                                fail!();
                            }
                            pc += 1;
                            let toplevel = ctx!().toplevel;
                            if matches!(code[pc], Inst::Success)
                                && ptr == end
                                && !(toplevel && self.must_advance && ptr == self.start)
                            {
                                self.ptr = ptr;
                                succeed!();
                            }
                        }
                        Inst::Repeat { until, .. } => {
                            let rep = self.alloc_rep(Rep {
                                count: -1,
                                pattern: pc as u32,
                                last_ptr: NULLP,
                                prev: self.repeat,
                            });
                            ctx!().rep = rep;
                            self.repeat = rep;
                            self.ptr = ptr;
                            call!(Jump::Repeat, until, true);
                        }
                        Inst::MaxUntil => {
                            let rep = self.repeat;
                            let r = self.reps[rep as usize];
                            let Inst::Repeat { min, max, .. } = code[r.pattern as usize] else {
                                unreachable!()
                            };
                            let body = r.pattern + 1;
                            self.ptr = ptr;
                            let count = r.count + 1;
                            {
                                let c = ctx!();
                                c.rep = rep;
                                c.count = count;
                            }
                            if count < min as isize {
                                // not enough matches
                                self.reps[rep as usize].count = count;
                                call!(Jump::MaxUntil1, body, true);
                            }
                            if (count < max as isize || max == MAXREPEAT) && ptr != r.last_ptr {
                                // we may have enough matches, but if we can match another
                                // item, do so
                                self.reps[rep as usize].count = count;
                                let lastmark = lastmark_save!();
                                self.mark_push(lastmark);
                                // zero-width match protection
                                ctx!().saved = r.last_ptr;
                                self.reps[rep as usize].last_ptr = ptr;
                                call!(Jump::MaxUntil2, body, true);
                            }
                            go = Go::MaxUntilTail;
                            continue 'main;
                        }
                        Inst::MinUntil => {
                            let rep = self.repeat;
                            let r = self.reps[rep as usize];
                            let Inst::Repeat { min, .. } = code[r.pattern as usize] else {
                                unreachable!()
                            };
                            self.ptr = ptr;
                            let count = r.count + 1;
                            {
                                let c = ctx!();
                                c.rep = rep;
                                c.count = count;
                            }
                            if count < min as isize {
                                // not enough matches
                                self.reps[rep as usize].count = count;
                                call!(Jump::MinUntil1, r.pattern + 1, true);
                            }
                            // see if the tail matches
                            self.repeat = r.prev;
                            let lastmark = lastmark_save!();
                            if self.repeat != NOREP {
                                self.mark_push(lastmark);
                            }
                            call!(Jump::MinUntil2, pc + 1, true);
                        }
                        Inst::PossessiveRepeat { .. } => {
                            self.ptr = ptr;
                            let rep = self.alloc_rep(Rep {
                                count: -1,
                                pattern: u32::MAX,
                                last_ptr: NULLP,
                                prev: self.repeat,
                            });
                            self.repeat = rep;
                            let c = ctx!();
                            c.rep = rep;
                            c.count = 0;
                            go = Go::PossRepeat1;
                            continue 'main;
                        }
                        Inst::AtomicGroup { .. } => {
                            self.ptr = ptr;
                            call!(Jump::AtomicGroup, pc + 1, false);
                        }
                        Inst::GroupRef(group) => {
                            let Some((p, e)) = self.group(group) else { fail!() };
                            let n = e - p;
                            if n > 0 {
                                if ptr >= end || end - ptr < n || subj[ptr..ptr + n] != subj[p..e]
                                {
                                    fail!();
                                }
                                ptr += n;
                            }
                            pc += 1;
                        }
                        Inst::GroupRefIgnore(group) => {
                            let Some((p, e)) = self.group(group) else { fail!() };
                            let n = e - p;
                            if n > 0 {
                                if ptr >= end
                                    || end - ptr < n
                                    || !subj[ptr..ptr + n].eq_ignore_ascii_case(&subj[p..e])
                                {
                                    fail!();
                                }
                                ptr += n;
                            }
                            pc += 1;
                        }
                        Inst::GroupRefExists { group, no } => {
                            if self.group(group).is_some() {
                                pc += 1;
                            } else {
                                pc = no as usize;
                            }
                        }
                        Inst::Assert { back, .. } => {
                            if ptr < back as usize {
                                fail!();
                            }
                            self.ptr = ptr - back as usize;
                            call!(Jump::Assert, pc + 1, false);
                        }
                        Inst::AssertNot { back, next } => {
                            if ptr >= back as usize {
                                self.ptr = ptr - back as usize;
                                let lastmark = lastmark_save!();
                                if self.repeat != NOREP {
                                    self.mark_push(lastmark);
                                }
                                call!(Jump::AssertNot, pc + 1, false);
                            }
                            pc = next as usize;
                        }
                    }
                },

                Go::BranchTry => {
                    let Inst::Branch(id) = code[pc] else { unreachable!() };
                    let alternatives = &prog.branches[id as usize];
                    let mut k = ctx!().count as usize;
                    loop {
                        if k >= alternatives.len() {
                            if self.repeat != NOREP {
                                let lastmark = ctx!().lastmark;
                                self.mark_pop_discard(lastmark);
                            }
                            fail!();
                        }
                        let alternative = alternatives[k] as usize;
                        // skip alternatives that cannot match the next byte
                        let skip = match code[alternative] {
                            Inst::Lit(c) => ptr >= end || subj[ptr] != c,
                            Inst::Set(id) => {
                                ptr >= end || !prog.sets[id as usize][subj[ptr] as usize]
                            }
                            _ => false,
                        };
                        if skip {
                            k += 1;
                            continue;
                        }
                        self.ptr = ptr;
                        if k + 1 == alternatives.len()
                            && (self.repeat == NOREP || ctx!().lastmark < 0)
                        {
                            // The last alternative: if it fails, the branch fails, and no
                            // marks were saved that would have to be restored or dropped,
                            // so it can be matched in this context. Whoever handles the
                            // failure restores `lastmark` and `lastindex`.
                            pc = alternative;
                            go = Go::Dispatch;
                            continue 'main;
                        }
                        ctx!().count = k as isize;
                        call!(Jump::Branch, alternative, true);
                    }
                }

                Go::RepeatOneTry => {
                    let Inst::RepeatOne { min, .. } = code[pc] else { unreachable!() };
                    let min = min as isize;
                    let mut count = ctx!().count;
                    if let Inst::Lit(chr) = code[pc + 1] {
                        // the tail starts with a literal: skip positions where the rest of
                        // the pattern cannot possibly match
                        while count >= min && (ptr >= end || subj[ptr] != chr) {
                            ptr = ptr.wrapping_sub(1);
                            count -= 1;
                        }
                    } else if prog.tails[pc] != u32::MAX {
                        // the same for a tail that starts with a set or with alternatives
                        // that start with known bytes
                        let set = &prog.sets[prog.tails[pc] as usize];
                        while count >= min && (ptr >= end || !set[subj[ptr] as usize]) {
                            ptr = ptr.wrapping_sub(1);
                            count -= 1;
                        }
                    }
                    if count < min {
                        if self.repeat != NOREP {
                            let lastmark = ctx!().lastmark;
                            self.mark_pop_discard(lastmark);
                        }
                        fail!();
                    }
                    ctx!().count = count;
                    self.ptr = ptr;
                    call!(Jump::RepeatOne, pc + 1, true);
                }

                Go::MinRepeatOneTry => {
                    let Inst::MinRepeatOne { max, .. } = code[pc] else { unreachable!() };
                    let count = ctx!().count;
                    if !(max == MAXREPEAT || count <= max as isize) {
                        if self.repeat != NOREP {
                            let lastmark = ctx!().lastmark;
                            self.mark_pop_discard(lastmark);
                        }
                        fail!();
                    }
                    self.ptr = ptr;
                    call!(Jump::MinRepeatOne, pc + 1, true);
                }

                Go::MaxUntilTail => {
                    // cannot match more repeated items here; make sure the tail matches
                    let rep = ctx!().rep;
                    self.repeat = self.reps[rep as usize].prev;
                    call!(Jump::MaxUntil3, pc + 1, true);
                }

                Go::PossRepeat1 => {
                    let Inst::PossessiveRepeat { min, .. } = code[pc] else { unreachable!() };
                    if ctx!().count < min as isize {
                        // not enough matches
                        call!(Jump::PossRepeat1, pc + 1, false);
                    }
                    // clear the position so that the loop below is entered
                    ptr = NULLP;
                    go = Go::PossRepeat2;
                }

                Go::PossRepeat2 => {
                    let Inst::PossessiveRepeat { max, .. } = code[pc] else { unreachable!() };
                    let count = ctx!().count;
                    if (count < max as isize || max == MAXREPEAT) && self.ptr != ptr {
                        let lastmark = lastmark_save!();
                        self.mark_push(lastmark);
                        // zero-width match protection
                        ptr = self.ptr;
                        call!(Jump::PossRepeat2, pc + 1, false);
                    }
                    go = Go::PossRepeatEnd;
                }

                Go::PossRepeatEnd => {
                    let Inst::PossessiveRepeat { next, .. } = code[pc] else { unreachable!() };
                    let rep = ctx!().rep;
                    self.repeat = self.reps[rep as usize].prev;
                    self.free_rep(rep);
                    pc = next as usize;
                    ptr = self.ptr;
                    go = Go::Dispatch;
                }

                Go::Return => {
                    let jump = self.stack.pop().unwrap().jump;
                    if self.stack.is_empty() {
                        return ret;
                    }
                    let c = *ctx!();
                    pc = c.pc as usize;
                    ptr = c.ptr;
                    match jump {
                        Jump::None => unreachable!(),
                        Jump::Branch => {
                            if ret {
                                if self.repeat != NOREP {
                                    self.mark_pop_discard(c.lastmark);
                                }
                                continue 'main;
                            }
                            if self.repeat != NOREP {
                                self.mark_pop_keep(c.lastmark);
                            }
                            lastmark_restore!();
                            ctx!().count += 1;
                            go = Go::BranchTry;
                        }
                        Jump::RepeatOne => {
                            if ret {
                                if self.repeat != NOREP {
                                    self.mark_pop_discard(c.lastmark);
                                }
                                continue 'main;
                            }
                            if self.repeat != NOREP {
                                self.mark_pop_keep(c.lastmark);
                            }
                            lastmark_restore!();
                            ptr = ptr.wrapping_sub(1);
                            ctx!().count -= 1;
                            go = Go::RepeatOneTry;
                        }
                        Jump::MinRepeatOne => {
                            if ret {
                                if self.repeat != NOREP {
                                    self.mark_pop_discard(c.lastmark);
                                }
                                continue 'main;
                            }
                            if self.repeat != NOREP {
                                self.mark_pop_keep(c.lastmark);
                            }
                            lastmark_restore!();
                            self.ptr = ptr;
                            let Inst::MinRepeatOne { single, .. } = code[pc] else {
                                unreachable!()
                            };
                            if self.count(single, ptr, 1) == 0 {
                                if self.repeat != NOREP {
                                    self.mark_pop_discard(c.lastmark);
                                }
                                fail!();
                            }
                            ptr += 1;
                            ctx!().count += 1;
                            go = Go::MinRepeatOneTry;
                        }
                        Jump::Repeat => {
                            self.repeat = self.reps[c.rep as usize].prev;
                            self.free_rep(c.rep);
                            continue 'main;
                        }
                        Jump::MaxUntil1 | Jump::MinUntil1 => {
                            if ret {
                                continue 'main;
                            }
                            self.reps[c.rep as usize].count = c.count - 1;
                            self.ptr = ptr;
                            fail!();
                        }
                        Jump::MaxUntil2 => {
                            self.reps[c.rep as usize].last_ptr = c.saved;
                            if ret {
                                self.mark_pop_discard(c.lastmark);
                                continue 'main;
                            }
                            self.mark_pop(c.lastmark);
                            lastmark_restore!();
                            self.reps[c.rep as usize].count = c.count - 1;
                            self.ptr = ptr;
                            go = Go::MaxUntilTail;
                        }
                        Jump::MaxUntil3 => {
                            // restore the repeat before returning
                            self.repeat = c.rep;
                            if ret {
                                continue 'main;
                            }
                            self.ptr = ptr;
                            fail!();
                        }
                        Jump::MinUntil2 => {
                            let repeat_of_tail = self.repeat;
                            // restore the repeat before returning
                            self.repeat = c.rep;
                            if ret {
                                if repeat_of_tail != NOREP {
                                    self.mark_pop_discard(c.lastmark);
                                }
                                continue 'main;
                            }
                            if repeat_of_tail != NOREP {
                                self.mark_pop(c.lastmark);
                            }
                            lastmark_restore!();
                            self.ptr = ptr;
                            let r = self.reps[c.rep as usize];
                            let Inst::Repeat { max, .. } = code[r.pattern as usize] else {
                                unreachable!()
                            };
                            if (c.count >= max as isize && max != MAXREPEAT) || ptr == r.last_ptr {
                                fail!();
                            }
                            self.reps[c.rep as usize].count = c.count;
                            // zero-width match protection
                            ctx!().saved = r.last_ptr;
                            self.reps[c.rep as usize].last_ptr = ptr;
                            call!(Jump::MinUntil3, r.pattern + 1, true);
                        }
                        Jump::MinUntil3 => {
                            self.reps[c.rep as usize].last_ptr = c.saved;
                            if ret {
                                continue 'main;
                            }
                            self.reps[c.rep as usize].count = c.count - 1;
                            self.ptr = ptr;
                            fail!();
                        }
                        Jump::PossRepeat1 => {
                            if ret {
                                ctx!().count += 1;
                                go = Go::PossRepeat1;
                            } else {
                                self.ptr = ptr;
                                self.repeat = self.reps[c.rep as usize].prev;
                                self.free_rep(c.rep);
                                fail!();
                            }
                        }
                        Jump::PossRepeat2 => {
                            if ret {
                                self.mark_pop_discard(c.lastmark);
                                ctx!().count += 1;
                                go = Go::PossRepeat2;
                            } else {
                                self.mark_pop(c.lastmark);
                                lastmark_restore!();
                                self.ptr = ptr;
                                go = Go::PossRepeatEnd;
                            }
                        }
                        Jump::AtomicGroup => {
                            if !ret {
                                self.ptr = ptr;
                                fail!();
                            }
                            let Inst::AtomicGroup { next } = code[pc] else { unreachable!() };
                            pc = next as usize;
                            ptr = self.ptr;
                            go = Go::Dispatch;
                        }
                        Jump::Assert => {
                            if !ret {
                                fail!();
                            }
                            let Inst::Assert { next, .. } = code[pc] else { unreachable!() };
                            pc = next as usize;
                            go = Go::Dispatch;
                        }
                        Jump::AssertNot => {
                            if ret {
                                if self.repeat != NOREP {
                                    self.mark_pop_discard(c.lastmark);
                                }
                                fail!();
                            }
                            if self.repeat != NOREP {
                                self.mark_pop(c.lastmark);
                            }
                            lastmark_restore!();
                            let Inst::AssertNot { next, .. } = code[pc] else { unreachable!() };
                            pc = next as usize;
                            go = Go::Dispatch;
                        }
                    }
                }
            }
        }
    }

    /// The equivalent of `sre_match`: matches at `self.start`.
    pub(crate) fn match_here(&mut self) -> bool {
        self.ptr = self.start;
        let min = self.prog.min_width;
        if min > 0 && self.ptr <= self.end && self.end - self.ptr < min {
            return false;
        }
        self.exec(true)
    }

    /// The equivalent of `sre_search`: finds the first match that starts at `self.start` or
    /// behind it. After a success, the match is between `self.start` and `self.ptr`.
    pub(crate) fn search(&mut self) -> bool {
        let prog = self.prog;
        let subj = self.subj;
        let mut ptr = self.start;
        let mut end = self.end;
        if ptr > end {
            return false;
        }
        let min = prog.min_width;
        if min > 0 && end - ptr < min {
            return false;
        }

        if !prog.prefix.is_empty() {
            // the pattern starts with a known prefix
            let prefix = &prog.prefix[..];
            let first = prefix[0];
            self.must_advance = false;
            while ptr < end {
                let Some(offset) = find_byte(&subj[ptr..end], first) else {
                    return false;
                };
                ptr += offset;
                if end - ptr < prefix.len() {
                    return false;
                }
                if subj[ptr..ptr + prefix.len()] == *prefix {
                    self.start = ptr;
                    self.ptr = ptr;
                    if self.exec(false) {
                        return true;
                    }
                    self.lastmark = -1;
                    self.lastindex = -1;
                }
                ptr += 1;
            }
            return false;
        }

        if let Some(first) = prog.first {
            // the pattern starts with a byte from a known set
            let set = &prog.sets[first as usize];
            self.must_advance = false;
            loop {
                let Some(offset) = subj[ptr..end].iter().position(|b| set[*b as usize]) else {
                    return false;
                };
                ptr += offset;
                self.start = ptr;
                self.ptr = ptr;
                if self.exec(false) {
                    return true;
                }
                ptr += 1;
                self.lastmark = -1;
                self.lastindex = -1;
            }
        }

        // general case
        if min > 1 {
            // adjust the end point
            end -= min - 1;
            if end <= ptr {
                end = ptr;
            }
        }
        self.start = ptr;
        self.ptr = ptr;
        let mut status = self.exec(true);
        self.must_advance = false;
        if !status && prog.anchored {
            return false;
        }
        while !status && ptr < end {
            ptr += 1;
            self.lastmark = -1;
            self.lastindex = -1;
            self.start = ptr;
            self.ptr = ptr;
            status = self.exec(false);
        }
        status
    }
}
