//! The lexer machinery of `pygments.lexer`: `Lexer.get_tokens`, `RegexLexer`,
//! `ExtendedRegexLexer`, `DelegatingLexer`, `bygroups`, `using` and `do_insertions`.

use super::data::{data, Action, JVal, Kind, LexerClass, NewState, Rule};
use super::lexers;
use super::token::{t, TokenType};
use super::ure::{self, uni, Match};
use crate::error::{Error, Result};

/// A token with its position (in code points) in the text that was lexed.
pub type Tok = (usize, TokenType, String);
/// Lexer options, in the order of a Python dict.
pub type Options = Vec<(String, JVal)>;

/// A lexer instance: a class and its options. Clones share the mutable state, like references
/// to the same Python object.
#[derive(Clone, Debug)]
pub struct Lexer {
    pub class: &'static LexerClass,
    pub options: Options,
    pub state: std::rc::Rc<std::cell::RefCell<LexState>>,
}

/// The attributes that the methods of some lexers change while they lex.
#[derive(Debug, Default)]
pub struct LexState {
    pub content_type: Option<String>,
    pub boundary: Option<String>,
    pub content_transfer_encoding: Option<String>,
    pub max_nested_level: i64,
    pub text: Vec<u32>,
    /// `SnowballLexer._start` and `_end`; `None` stands for the initial `'`.
    pub snowball_start: Option<Vec<u32>>,
    pub snowball_end: Option<Vec<u32>>,
}

/// The context of an `ExtendedRegexLexer`.
pub struct Ctx {
    pub pos: usize,
    pub end: usize,
    pub stack: Vec<String>,
    /// `ctx.heredocstack` of the Ruby lexer.
    pub heredocstack: Vec<(bool, String)>,
    /// The indentation state of `YamlLexerContext`.
    pub indent_stack: Vec<i64>,
    pub indent: i64,
    pub next_indent: i64,
    pub block_scalar_indent: Option<i64>,
    /// The attributes that `_indentation` and `_starts_block` of the CSS module set.
    pub last_indentation: Option<Vec<u32>>,
    pub block_state: Option<String>,
    pub block_indentation: Option<Vec<u32>>,
    /// `ctx.opening_brace` of the BibTeX lexer.
    pub opening_brace: Option<Vec<u32>>,
    /// `ctx.perl6_token_nesting_level` of the Perl 6 lexer; `None` until it is first set.
    pub perl6_token_nesting_level: Option<i64>,
}

impl Ctx {
    /// `LexerContext(text, pos, stack)`.
    pub fn new(len: usize, pos: usize, stack: Vec<String>) -> Ctx {
        Ctx {
            pos,
            end: len,
            stack,
            heredocstack: Vec::new(),
            indent_stack: Vec::new(),
            indent: -1,
            next_indent: 0,
            block_scalar_indent: None,
            last_indentation: None,
            block_state: None,
            block_indentation: None,
            opening_brace: None,
            perl6_token_nesting_level: None,
        }
    }
}

/// A match, or the `_PseudoMatch` that `bygroups` hands to nested callbacks.
#[derive(Clone, Copy)]
pub enum M<'a> {
    Real(&'a Match<'a>, &'a ure::Regex),
    Pseudo { start: usize, text: &'a [u32] },
}

impl<'a> M<'a> {
    pub fn start(&self) -> usize {
        match self {
            M::Real(m, _) => m.start(),
            M::Pseudo { start, .. } => *start,
        }
    }

    pub fn end(&self) -> usize {
        match self {
            M::Real(m, _) => m.end(),
            M::Pseudo { start, text } => start + text.len(),
        }
    }

    /// The text that the match was found in; for a pseudo match only the matched text.
    pub fn subject(&self) -> &'a [u32] {
        match self {
            M::Real(m, _) => m.subject(),
            M::Pseudo { text, .. } => text,
        }
    }

    pub fn text(&self) -> &'a [u32] {
        match self {
            M::Real(m, _) => m.as_slice(),
            M::Pseudo { text, .. } => text,
        }
    }

    /// `match.group(name)` with `match.start(name)`.
    pub fn named(&self, name: &str) -> Result<Option<(usize, &'a [u32])>> {
        match self {
            M::Real(_, rx) => match rx.groupindex().get(name) {
                Some(i) => self.group(*i),
                None => Err(Error::Index("no such group".into())),
            },
            M::Pseudo { .. } => Err(Error::Index("No such group".into())),
        }
    }

    /// `match.group(i)` with `match.start(i)`; an error where Python raises `IndexError`.
    pub fn group(&self, i: usize) -> Result<Option<(usize, &'a [u32])>> {
        match self {
            M::Real(m, _) => {
                if i > m.groups() {
                    return Err(Error::Index("no such group".into()));
                }
                Ok(m.span(i).map(|(s, _)| (s, m.group(i).unwrap())))
            }
            M::Pseudo { start, text } => {
                if i != 0 {
                    return Err(Error::Index("No such group".into()));
                }
                Ok(Some((*start, text)))
            }
        }
    }
}

pub fn not_ported(what: &str) -> Error {
    Error::NotImplemented(format!("the Pygments {} is not ported", what))
}

/// Python truthiness of an option value given as a string, like `get_bool_opt`.
pub fn get_bool_opt(options: &Options, name: &str, default: bool) -> Result<bool> {
    match options.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v) {
        None => Ok(default),
        Some(JVal::Bool(b)) => Ok(*b),
        Some(JVal::Num(n)) => Ok(*n != 0.0),
        Some(JVal::Str(s)) => {
            let s = ure::to_string(s).to_lowercase();
            match s.as_str() {
                "1" | "yes" | "true" | "on" => Ok(true),
                "0" | "no" | "false" | "off" => Ok(false),
                _ => Err(Error::Value(format!("Invalid value {:?} for option {}", s, name))),
            }
        }
        Some(JVal::Null) => Ok(false),
        Some(_) => Err(Error::Value(format!("Invalid type for option {}", name))),
    }
}

pub fn get_int_opt(options: &Options, name: &str, default: i64) -> Result<i64> {
    match options.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v) {
        None => Ok(default),
        Some(JVal::Num(n)) => Ok(*n as i64),
        Some(JVal::Bool(b)) => Ok(*b as i64),
        Some(JVal::Str(s)) => ure::to_string(s)
            .parse()
            .map_err(|_| Error::Value(format!("Invalid value for option {}", name))),
        Some(_) => Err(Error::Value(format!("Invalid type for option {}", name))),
    }
}

pub fn get_opt<'a>(options: &'a Options, name: &str) -> Option<&'a JVal> {
    options.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn merge(base: &Options, more: &Options) -> Options {
    let mut out = base.clone();
    for (k, v) in more {
        if let Some(slot) = out.iter_mut().find(|(key, _)| key == k) {
            slot.1 = v.clone();
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

/// `str.strip()` on code points.
pub fn strip_ws(text: &[u32]) -> &[u32] {
    let start = text.iter().position(|c| !uni::is_space(*c)).unwrap_or(text.len());
    let end = text.iter().rposition(|c| !uni::is_space(*c)).map_or(start, |k| k + 1);
    &text[start..end.max(start)]
}

/// `str.expandtabs(tabsize)`.
pub fn expandtabs(text: &[u32], tabsize: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(text.len());
    let mut col = 0;
    for &c in text {
        if c == 0x09 {
            let n = tabsize - col % tabsize;
            out.extend(std::iter::repeat(0x20).take(n));
            col += n;
        } else {
            out.push(c);
            col = if c == 0x0A || c == 0x0D { 0 } else { col + 1 };
        }
    }
    out
}

/// A Python slice `v[start:end]` on code points with Python's rules for negative bounds.
pub fn py_slice(v: &[u32], start: isize, end: Option<isize>) -> &[u32] {
    let n = v.len() as isize;
    let fix = |k: isize| -> usize {
        let k = if k < 0 { (k + n).max(0) } else { k.min(n) };
        k as usize
    };
    let s = fix(start);
    let e = end.map_or(v.len(), fix);
    if e <= s {
        &[]
    } else {
        &v[s..e]
    }
}

/// `do_insertions`: inserts token lists into a token stream at the given offsets.
pub fn do_insertions(insertions: Vec<(usize, Vec<Tok>)>, tokens: Vec<Tok>) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut insertions = insertions.into_iter();
    let Some((index, mut itokens)) = insertions.next() else {
        return tokens;
    };
    let mut index = index as isize;
    let mut realpos: Option<isize> = None;
    let mut insleft = true;
    for (i, t, v) in tokens {
        let i = i as isize;
        if realpos.is_none() {
            realpos = Some(i);
        }
        let mut rp = realpos.unwrap();
        let vc = ure::codepoints(&v);
        let n = vc.len() as isize;
        let mut oldi: isize = 0;
        while insleft && i + n >= index {
            let tmpval = py_slice(&vc, oldi, Some(index - i));
            if !tmpval.is_empty() {
                out.push((rp as usize, t, ure::to_string(tmpval)));
                rp += tmpval.len() as isize;
            }
            for (_, it, iv) in std::mem::take(&mut itokens) {
                let k = iv.chars().count() as isize;
                out.push((rp as usize, it, iv));
                rp += k;
            }
            oldi = index - i;
            match insertions.next() {
                Some((x, toks)) => {
                    index = x as isize;
                    itokens = toks;
                }
                None => {
                    insleft = false;
                    break;
                }
            }
        }
        if oldi < n {
            let rest = py_slice(&vc, oldi, None);
            out.push((rp as usize, t, ure::to_string(rest)));
            rp += n - oldi;
        }
        realpos = Some(rp);
    }
    while insleft {
        let mut rp = match realpos {
            Some(x) if x != 0 => x,
            _ => 0,
        };
        for (_, it, iv) in std::mem::take(&mut itokens) {
            let k = iv.chars().count() as isize;
            out.push((rp as usize, it, iv));
            rp += k;
        }
        realpos = Some(rp);
        match insertions.next() {
            Some((_, toks)) => itokens = toks,
            None => insleft = false,
        }
    }
    out
}

impl Lexer {
    /// An instance of the lexer class with the given Python class name.
    pub fn new(key: &str, options: Options) -> Result<Lexer> {
        let class = data().class(key).ok_or_else(|| not_ported(&format!("lexer class {}", key)))?;
        Ok(Lexer::with(class, options))
    }

    /// An instance of a class; this runs what the `__init__` of the class does to the state.
    pub fn with(class: &'static LexerClass, options: Options) -> Lexer {
        let mut options = options;
        if class.overrides.iter().any(|o| o == "RobotFrameworkLexer.__init__") {
            // `RobotFrameworkLexer.__init__` overrides these two options
            for (k, v) in [("tabsize", JVal::Num(2.0)), ("encoding", JVal::Str(ure::codepoints("UTF-8")))] {
                match options.iter_mut().find(|(key, _)| key == k) {
                    Some(slot) => slot.1 = v,
                    None => options.push((k.to_string(), v)),
                }
            }
        }
        let mut state = LexState::default();
        if class.mro.iter().any(|c| c == "MIMELexer") {
            let text = |name: &str| get_opt(&options, name).map(JVal::str);
            state.boundary = text("Multipart-Boundary");
            state.content_transfer_encoding = text("Content_Transfer_Encoding");
            state.content_type = Some(text("Content_Type").unwrap_or_else(|| "text/plain".into()));
            state.max_nested_level = get_int_opt(&options, "MIME-max-level", -1).unwrap_or(-1);
        }
        Lexer { class, options, state: std::rc::Rc::new(std::cell::RefCell::new(state)) }
    }

    /// The `name` attribute of the class.
    pub fn name(&self) -> &str {
        &self.class.name
    }

    pub fn key(&self) -> &str {
        &self.class.key
    }

    pub fn bool_opt(&self, name: &str, default: bool) -> Result<bool> {
        get_bool_opt(&self.options, name, default)
    }

    /// `Lexer._preprocess_lexer_input` for a text that is already decoded.
    pub fn preprocess(&self, text: &[u32]) -> Result<Vec<u32>> {
        let mut text: &[u32] = text;
        if text.first() == Some(&0xFEFF) {
            text = &text[1..];
        }
        self.preprocess_decoded(text)
    }

    /// `Lexer._preprocess_lexer_input` for a byte string that `guess_decode` decoded: a byte
    /// order mark is not removed in this case.
    pub fn preprocess_decoded(&self, text: &[u32]) -> Result<Vec<u32>> {
        let mut out = Vec::with_capacity(text.len() + 1);
        let mut k = 0;
        while k < text.len() {
            let c = text[k];
            if c == 0x0D {
                out.push(0x0A);
                if text.get(k + 1) == Some(&0x0A) {
                    k += 1;
                }
            } else {
                out.push(c);
            }
            k += 1;
        }
        let stripall = self.bool_opt("stripall", false)?;
        let stripnl = self.bool_opt("stripnl", true)?;
        let mut out = if stripall {
            strip_ws(&out).to_vec()
        } else if stripnl {
            let s = out.iter().position(|c| *c != 0x0A).unwrap_or(out.len());
            let e = out.iter().rposition(|c| *c != 0x0A).map_or(s, |k| k + 1);
            out[s..e.max(s)].to_vec()
        } else {
            out
        };
        let tabsize = get_int_opt(&self.options, "tabsize", 0)?;
        if tabsize > 0 {
            out = expandtabs(&out, tabsize as usize);
        }
        if self.bool_opt("ensurenl", true)? && out.last() != Some(&0x0A) {
            out.push(0x0A);
        }
        Ok(out)
    }

    /// `Lexer.get_tokens` for a decoded text.
    pub fn get_tokens(&self, text: &[u32]) -> Result<Vec<(TokenType, String)>> {
        lexers::reset_class_state();
        let text = self.preprocess(text)?;
        Ok(self.get_tokens_unprocessed(&text, None)?.into_iter().map(|(_, t, v)| (t, v)).collect())
    }

    /// `get_tokens_unprocessed`, with the optional initial state stack of `RegexLexer`.
    pub fn get_tokens_unprocessed(&self, text: &[u32], stack: Option<&[String]>) -> Result<Vec<Tok>> {
        if let Some(result) = lexers::custom(self, text, stack) {
            return result;
        }
        if !self.class.pure {
            return Err(not_ported(&format!("lexer {}", self.class.key)));
        }
        self.run_table(text, stack)
    }

    /// Runs the dumped table of the lexer according to its kind.
    pub fn run_table(&self, text: &[u32], stack: Option<&[String]>) -> Result<Vec<Tok>> {
        match self.class.kind {
            Kind::Regex => self.run_regex(text, stack),
            Kind::Extended => {
                if stack.is_some() {
                    return Err(Error::Type(
                        "get_tokens_unprocessed() got an unexpected keyword argument 'stack'".into(),
                    ));
                }
                let mut ctx = Ctx::new(text.len(), 0, vec!["root".into()]);
                self.run_extended(text, &mut ctx)
            }
            Kind::Delegating => self.run_delegating(text),
            Kind::Lexer => Err(not_ported(&format!("lexer {}", self.class.key))),
        }
    }

    fn rules(&self, state: &str) -> Result<&'static [Rule]> {
        let index = self
            .class
            .states
            .get(state)
            .ok_or_else(|| Error::Key(format!("{:?}", state)))?;
        Ok(&data().rulesets[*index])
    }

    /// The loop of `RegexLexer.get_tokens_unprocessed` over the dumped token table.
    pub fn run_regex(&self, text: &[u32], stack: Option<&[String]>) -> Result<Vec<Tok>> {
        let mut out = Vec::new();
        self.run_regex_into(text, stack, &mut out)?;
        Ok(out)
    }

    pub fn run_regex_into(&self, text: &[u32], stack: Option<&[String]>, out: &mut Vec<Tok>) -> Result<()> {
        let d = data();
        let mut pos = 0;
        let mut statestack: Vec<String> = match stack {
            Some(s) => s.to_vec(),
            None => vec!["root".to_string()],
        };
        let mut rules = self.rules(statestack.last().unwrap())?;
        'outer: loop {
            for rule in rules {
                let rx = d.regex(rule.pattern).map_err(Error::Value)?;
                let Some(m) = rx.match_at(text, pos, usize::MAX) else { continue };
                match &rule.action {
                    Action::Nothing => {}
                    Action::Token(t) => out.push((pos, *t, m.text())),
                    other => self.run_action(other, M::Real(&m, rx), None, out)?,
                }
                pos = m.end();
                match &rule.new_state {
                    NewState::Keep => {}
                    NewState::Tuple(states) => {
                        for state in states {
                            if state == "#pop" {
                                if statestack.len() > 1 {
                                    statestack.pop();
                                }
                            } else if state == "#push" {
                                let top = statestack.last().unwrap().clone();
                                statestack.push(top);
                            } else {
                                statestack.push(state.clone());
                            }
                        }
                        rules = self.rules(statestack.last().unwrap())?;
                    }
                    NewState::Pop(n) => {
                        if *n >= statestack.len() {
                            statestack.truncate(1);
                        } else {
                            statestack.truncate(statestack.len() - n);
                        }
                        rules = self.rules(statestack.last().unwrap())?;
                    }
                    NewState::Push => {
                        let top = statestack.last().unwrap().clone();
                        statestack.push(top);
                        rules = self.rules(statestack.last().unwrap())?;
                    }
                }
                continue 'outer;
            }
            let Some(&c) = text.get(pos) else { break };
            if c == 0x0A {
                statestack = vec!["root".to_string()];
                rules = self.rules("root")?;
                out.push((pos, t::Whitespace(), "\n".into()));
                pos += 1;
                continue;
            }
            out.push((pos, t::Error(), ure::to_string(&[c])));
            pos += 1;
        }
        Ok(())
    }

    /// The loop of `ExtendedRegexLexer.get_tokens_unprocessed`.
    pub fn run_extended(&self, text: &[u32], ctx: &mut Ctx) -> Result<Vec<Tok>> {
        let mut out = Vec::new();
        let d = data();
        let mut rules = self.rules(ctx.stack.last().map(String::as_str).unwrap_or("root"))?;
        'outer: loop {
            for rule in rules {
                let rx = d.regex(rule.pattern).map_err(Error::Value)?;
                let Some(m) = rx.match_at(text, ctx.pos, ctx.end) else { continue };
                match &rule.action {
                    Action::Nothing => {}
                    Action::Token(t) => {
                        out.push((ctx.pos, *t, m.text()));
                        ctx.pos = m.end();
                    }
                    other => {
                        self.run_action(other, M::Real(&m, rx), Some(ctx), &mut out)?;
                        if matches!(rule.new_state, NewState::Keep) {
                            rules = self.rules(ctx.stack.last().unwrap())?;
                        }
                    }
                }
                match &rule.new_state {
                    NewState::Keep => {}
                    NewState::Tuple(states) => {
                        for state in states {
                            if state == "#pop" {
                                if ctx.stack.len() > 1 {
                                    ctx.stack.pop();
                                }
                            } else if state == "#push" {
                                let top = ctx.stack.last().unwrap().clone();
                                ctx.stack.push(top);
                            } else {
                                ctx.stack.push(state.clone());
                            }
                        }
                        rules = self.rules(ctx.stack.last().unwrap())?;
                    }
                    NewState::Pop(n) => {
                        if *n >= ctx.stack.len() {
                            ctx.stack.truncate(1);
                        } else {
                            let k = ctx.stack.len() - n;
                            ctx.stack.truncate(k);
                        }
                        rules = self.rules(ctx.stack.last().unwrap())?;
                    }
                    NewState::Push => {
                        let top = ctx.stack.last().unwrap().clone();
                        ctx.stack.push(top);
                        rules = self.rules(ctx.stack.last().unwrap())?;
                    }
                }
                continue 'outer;
            }
            if ctx.pos >= ctx.end {
                break;
            }
            let Some(&c) = text.get(ctx.pos) else { break };
            if c == 0x0A {
                ctx.stack = vec!["root".to_string()];
                rules = self.rules("root")?;
                out.push((ctx.pos, t::Text(), "\n".into()));
                ctx.pos += 1;
                continue;
            }
            out.push((ctx.pos, t::Error(), ure::to_string(&[c])));
            ctx.pos += 1;
        }
        Ok(out)
    }

    /// Runs a callable action: `bygroups`, `using` or a hand-ported callback.
    pub fn run_action(&self, action: &Action, m: M, mut ctx: Option<&mut Ctx>, out: &mut Vec<Tok>) -> Result<()> {
        match action {
            Action::Nothing => Ok(()),
            Action::Token(t) => {
                // only reachable inside bygroups through a pseudo match
                let text = m.text();
                if !text.is_empty() {
                    out.push((m.start(), *t, ure::to_string(text)));
                }
                Ok(())
            }
            Action::ByGroups(actions) => {
                for (i, a) in actions.iter().enumerate() {
                    match a {
                        Action::Nothing => continue,
                        Action::Token(t) => {
                            if let Some((s, data)) = m.group(i + 1)? {
                                if !data.is_empty() {
                                    out.push((s, *t, ure::to_string(data)));
                                }
                            }
                        }
                        other => {
                            if let Some((s, data)) = m.group(i + 1)? {
                                if let Some(ctx) = ctx.as_deref_mut() {
                                    ctx.pos = s;
                                }
                                self.run_action(other, M::Pseudo { start: s, text: data }, ctx.as_deref_mut(), out)?;
                            }
                        }
                    }
                }
                if let Some(ctx) = ctx {
                    ctx.pos = m.end();
                }
                Ok(())
            }
            Action::Using { target, kwargs, stack } => {
                let lx = match target {
                    None if kwargs.is_empty() => self.clone(),
                    None => Lexer::with(self.class, merge(&self.options, kwargs)),
                    Some(key) => Lexer::new(key, merge(&self.options, kwargs))?,
                };
                let s = m.start();
                let toks = lx.get_tokens_unprocessed(m.text(), stack.as_deref())?;
                out.extend(toks.into_iter().map(|(i, t, v)| (i + s, t, v)));
                if let Some(ctx) = ctx {
                    ctx.pos = m.end();
                }
                Ok(())
            }
            Action::Custom { name, closure } => match lexers::callback(self, name, closure, m, ctx, out) {
                Some(result) => result,
                None => Err(not_ported(&format!("callback {}", name))),
            },
        }
    }

    fn run_delegating(&self, text: &[u32]) -> Result<Vec<Tok>> {
        let delegation = self.class.delegation.as_ref().unwrap();
        let root = Lexer::new(&delegation.root, merge(&delegation.root_options, &self.options))?;
        let language = Lexer::new(&delegation.language, merge(&delegation.language_options, &self.options))?;
        delegate(&root, &language, delegation.needle, text)
    }
}

/// `DelegatingLexer.get_tokens_unprocessed`.
pub fn delegate(root: &Lexer, language: &Lexer, needle: TokenType, text: &[u32]) -> Result<Vec<Tok>> {
    let mut buffered: Vec<u32> = Vec::new();
    let mut insertions = Vec::new();
    let mut lng_buffer = Vec::new();
    for (i, t, v) in language.get_tokens_unprocessed(text, None)? {
        if t == needle {
            if !lng_buffer.is_empty() {
                insertions.push((buffered.len(), std::mem::take(&mut lng_buffer)));
            }
            buffered.extend(v.chars().map(|c| c as u32));
        } else {
            lng_buffer.push((i, t, v));
        }
    }
    if !lng_buffer.is_empty() {
        insertions.push((buffered.len(), lng_buffer));
    }
    Ok(do_insertions(insertions, root.get_tokens_unprocessed(&buffered, None)?))
}
