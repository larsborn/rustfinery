//! Ports of the custom `get_tokens_unprocessed` methods and callbacks of Pygments lexers.
//!
//! The collections of strings, compiled patterns and other attributes that these methods use
//! are dumped with the lexer (`LexerClass::attrs`, `LexerClass::sets`) or as module globals.

use std::collections::HashSet;

use super::json;
use crate::error::{Error, Result};
use crate::units::sinks::pygments::data::{data, Action, JVal};
use crate::units::sinks::pygments::engine::{do_insertions, get_bool_opt, get_opt, Ctx, Lexer, Tok, M};
use crate::units::sinks::pygments::format::splitlines_keepends;
use crate::units::sinks::pygments::token::{t, TokenType};
use crate::units::sinks::pygments::ure::{self, uni, Regex};

pub(super) fn attr_set(lexer: &Lexer, name: &str) -> Result<&'static HashSet<String>> {
    lexer
        .class
        .sets
        .get(name)
        .ok_or_else(|| Error::NotImplemented(format!("attribute {} of {} is not dumped", name, lexer.class.key)))
}

fn global_set(name: &str) -> Result<&'static HashSet<String>> {
    data()
        .global_sets
        .get(name)
        .ok_or_else(|| Error::NotImplemented(format!("global {} is not dumped", name)))
}

pub(super) fn attr(lexer: &Lexer, name: &str) -> Result<&'static JVal> {
    lexer
        .class
        .attrs
        .get(name)
        .ok_or_else(|| Error::NotImplemented(format!("attribute {} of {} is not dumped", name, lexer.class.key)))
}

pub(super) fn attr_regex(lexer: &Lexer, name: &str) -> Result<Regex> {
    let v = attr(lexer, name)?;
    match (v.get("regex"), v.get("flags")) {
        (Some(JVal::Str(p)), Some(f)) => Regex::new(p, f.num() as u32),
        _ => Err(Error::NotImplemented(format!("attribute {} is not a pattern", name))),
    }
}

fn attr_class(lexer: &Lexer, name: &str) -> Result<String> {
    attr(lexer, name)?
        .get("class")
        .map(JVal::str)
        .ok_or_else(|| Error::NotImplemented(format!("attribute {} is not a class", name)))
}

/// Replaces the token type of tokens for which the function returns one.
fn remap(tokens: Vec<Tok>, f: impl Fn(TokenType, &str) -> Option<TokenType>) -> Vec<Tok> {
    tokens
        .into_iter()
        .map(|(i, tt, v)| match f(tt, &v) {
            Some(nt) => (i, nt, v),
            None => (i, tt, v),
        })
        .collect()
}

fn root_stack(extra: Option<&str>) -> Vec<String> {
    let mut stack = vec!["root".to_string()];
    if let Some(e) = extra {
        stack.push(e.to_string());
    }
    stack
}

fn cfamily(lexer: &Lexer, text: &[u32], stack: Option<&[String]>) -> Result<Vec<Tok>> {
    let tokens = lexer.run_regex(text, stack)?;
    let stdlib = lexer.bool_opt("stdlibhighlighting", true)?;
    let c99 = lexer.bool_opt("c99highlighting", true)?;
    let c11 = lexer.bool_opt("c11highlighting", true)?;
    let platform = lexer.bool_opt("platformhighlighting", true)?;
    let stdlib_types = attr_set(lexer, "stdlib_types")?;
    let c99_types = attr_set(lexer, "c99_types")?;
    let c11_types = attr_set(lexer, "c11_atomic_types")?;
    let linux_types = attr_set(lexer, "linux_types")?;
    let name = t::Name();
    Ok(remap(tokens, |tt, v| {
        if tt != name {
            return None;
        }
        let hit = (stdlib && stdlib_types.contains(v))
            || (c99 && c99_types.contains(v))
            || (c11 && c11_types.contains(v))
            || (platform && linux_types.contains(v));
        hit.then(t::KeywordType)
    }))
}

/// Remaps every token whose value is in one of the sets, in order.
fn remap_by_sets(lexer: &Lexer, tokens: Vec<Tok>, only: Option<TokenType>, rules: &[(&str, TokenType)]) -> Result<Vec<Tok>> {
    let sets = rules.iter().map(|(n, tt)| Ok((attr_set(lexer, n)?, *tt))).collect::<Result<Vec<_>>>()?;
    Ok(remap(tokens, |tt, v| {
        if only.is_some_and(|o| o != tt) {
            return None;
        }
        sets.iter().find(|(s, _)| s.contains(v)).map(|(_, nt)| *nt)
    }))
}

fn cocoa(tokens: Vec<Tok>) -> Result<Vec<Tok>> {
    let a = global_set("pygments.lexers._cocoa_builtins:COCOA_INTERFACES")?;
    let b = global_set("pygments.lexers._cocoa_builtins:COCOA_PROTOCOLS")?;
    let c = global_set("pygments.lexers._cocoa_builtins:COCOA_PRIMITIVES")?;
    let (name, class) = (t::Name(), t::NameClass());
    Ok(remap(tokens, |tt, v| {
        ((tt == name || tt == class) && (a.contains(v) || b.contains(v) || c.contains(v))).then(t::NameBuiltinPseudo)
    }))
}

fn lua(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let functions = attr_set(lexer, "_functions")?;
    let mut out = Vec::new();
    for (i, tt, v) in lexer.run_regex(text, None)? {
        if tt == t::NameBuiltin() && !functions.contains(&v) {
            if v.contains('.') {
                let parts: Vec<&str> = v.split('.').collect();
                if parts.len() != 2 {
                    return Err(Error::Value(format!(
                        "too many values to unpack (expected 2, got {})",
                        parts.len()
                    )));
                }
                let n = parts[0].chars().count();
                out.push((i, t::Name(), parts[0].to_string()));
                out.push((i + n, t::Punctuation(), ".".into()));
                out.push((i + n + 1, t::Name(), parts[1].to_string()));
            } else {
                out.push((i, t::Name(), v));
            }
            continue;
        }
        out.push((i, tt, v));
    }
    Ok(out)
}

fn luau(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let builtins = attr_set(lexer, "_builtins")?;
    let max_parts = builtins.iter().map(|b| b.matches('.').count() + 1).max().unwrap_or(0);
    let mut out = Vec::new();
    for (index, tt, value) in lexer.run_regex(text, None)? {
        if tt == t::Name() || tt == t::NameOther() {
            let split: Vec<&str> = value.split('.').collect();
            let mut complete: &[&str] = &split;
            let mut new_index = index;
            for position in (1..=split.len().min(max_parts)).rev() {
                let potential = split[..position].join(".");
                if builtins.contains(&potential) {
                    let n = potential.chars().count();
                    out.push((index, t::NameBuiltin(), potential));
                    new_index += n;
                    complete = &split[position..];
                    if !complete.is_empty() {
                        out.push((new_index, t::Punctuation(), ".".into()));
                        new_index += 1;
                    }
                    break;
                }
            }
            for (position, sub) in complete.iter().enumerate() {
                if position + 1 == complete.len() {
                    let kind = if tt == t::Name() { t::NameVariable() } else { t::NameFunction() };
                    out.push((new_index, kind, sub.to_string()));
                    continue;
                }
                out.push((new_index, t::NameVariable(), sub.to_string()));
                new_index += sub.chars().count();
                out.push((new_index, t::Punctuation(), ".".into()));
                new_index += 1;
            }
            continue;
        }
        out.push((index, tt, value));
    }
    Ok(out)
}

fn scheme(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let keywords = global_set("pygments.lexers._scheme_builtins:scheme_keywords")?;
    let builtins = global_set("pygments.lexers._scheme_builtins:scheme_builtins")?;
    let (f, var) = (t::NameFunction(), t::NameVariable());
    Ok(remap(lexer.run_regex(text, None)?, |tt, v| {
        if tt != f && tt != var {
            return None;
        }
        if keywords.contains(v) {
            Some(t::Keyword())
        } else if builtins.contains(v) {
            Some(t::NameBuiltin())
        } else {
            None
        }
    }))
}

/// `VimLexer.is_in`.
fn vim_is_in(w: &str, mapping: &[JVal]) -> bool {
    let pair = |k: usize| -> (String, String) {
        let item = mapping[k].list();
        (item.first().map(JVal::str).unwrap_or_default(), item.get(1).map(JVal::str).unwrap_or_default())
    };
    let prefix = |s: &str, n: usize| -> String { s.chars().take(n).collect() };
    // bisect(mapping, (w,)): the entries before p compare less than or equal to (w,), which
    // means that their first element is less than w
    let p = {
        let (mut lo, mut hi) = (0, mapping.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            if pair(mid).0.as_str() < w {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    };
    let wn = w.chars().count();
    if p > 0 {
        let (a, b) = pair(p - 1);
        if a == prefix(w, a.chars().count()) && prefix(&b, wn) == w {
            return true;
        }
    }
    if p < mapping.len() {
        let (a, b) = pair(p);
        return a == prefix(w, a.chars().count()) && prefix(&b, wn) == w;
    }
    false
}

fn shell_session(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let inner = Lexer::new(&attr_class(lexer, "_innerLexerCls")?, lexer.options.clone())?;
    let venv_re = attr_regex(lexer, "_venv")?;
    let ps1 = attr_regex(lexer, "_ps1rgx")?;
    let ps2: Vec<u32> = ure::codepoints(&attr(lexer, "_ps2")?.str());
    let bare = matches!(attr(lexer, "_bare_continuation"), Ok(JVal::Bool(true)));
    let line_re = line_re();
    let prompt = t::GenericPrompt();
    let mut out = Vec::new();
    let mut pos = 0;
    let mut curcode: Vec<u32> = Vec::new();
    let mut insertions: Vec<(usize, Vec<Tok>)> = Vec::new();
    let mut backslash_continuation = false;
    let ends_with_continuation = |c: &[u32]| c.ends_with(&[0x5C, 0x0A]);
    for m in line_re.find_iter(text) {
        let mut line: &[u32] = m.as_slice();
        if let Some(vm) = venv_re.match_at(line, 0, usize::MAX) {
            let venv = vm.group_text(1).unwrap_or_default();
            let ws = vm.group_text(2).unwrap_or_default();
            insertions.push((curcode.len(), vec![(0, prompt.child("VirtualEnv"), venv)]));
            if !ws.is_empty() {
                insertions.push((curcode.len(), vec![(0, t::Text(), ws)]));
            }
            line = &line[vm.end()..];
        }
        if let Some(pm) = ps1.match_at(line, 0, usize::MAX) {
            if insertions.is_empty() {
                pos = m.start();
            }
            insertions.push((curcode.len(), vec![(0, prompt, pm.group_text(1).unwrap_or_default())]));
            curcode.extend_from_slice(pm.group(2).unwrap_or(&[]));
            backslash_continuation = ends_with_continuation(&curcode);
        } else if backslash_continuation {
            if line.starts_with(&ps2) {
                insertions.push((curcode.len(), vec![(0, prompt, ure::to_string(&line[..ps2.len()]))]));
                curcode.extend_from_slice(&line[ps2.len()..]);
            } else {
                curcode.extend_from_slice(line);
            }
            backslash_continuation = ends_with_continuation(&curcode);
        } else if bare && line.starts_with(&ps2) {
            insertions.push((curcode.len(), vec![(0, prompt, ure::to_string(&line[..ps2.len()]))]));
            curcode.extend_from_slice(&line[ps2.len()..]);
        } else {
            if !insertions.is_empty() {
                let toks = inner.get_tokens_unprocessed(&curcode, None)?;
                for (i, tt, v) in do_insertions(std::mem::take(&mut insertions), toks) {
                    out.push((pos + i, tt, v));
                }
            }
            out.push((m.start(), t::GenericOutput(), ure::to_string(line)));
            insertions.clear();
            curcode.clear();
        }
    }
    if !insertions.is_empty() {
        let toks = inner.get_tokens_unprocessed(&curcode, None)?;
        for (i, tt, v) in do_insertions(insertions, toks) {
            out.push((pos + i, tt, v));
        }
    }
    Ok(out)
}

/// The common state of the console lexers: code lines collected with their prompts.
struct Session {
    curcode: Vec<u32>,
    insertions: Vec<(usize, Vec<Tok>)>,
    out: Vec<Tok>,
}

impl Session {
    fn new() -> Session {
        Session { curcode: Vec::new(), insertions: Vec::new(), out: Vec::new() }
    }

    fn prompt(&mut self, toks: Vec<Tok>, code: &[u32]) {
        self.insertions.push((self.curcode.len(), toks));
        self.curcode.extend_from_slice(code);
    }

    /// `if curcode: yield from do_insertions(insertions, inner.get_tokens_unprocessed(curcode))`
    fn flush(&mut self, inner: &Lexer) -> Result<()> {
        if !self.curcode.is_empty() {
            let toks = inner.get_tokens_unprocessed(&self.curcode, None)?;
            self.out.extend(do_insertions(std::mem::take(&mut self.insertions), toks));
            self.curcode.clear();
        }
        Ok(())
    }
}

fn s(text: &[u32]) -> String {
    ure::to_string(text)
}

/// The console lexers of Dylan, Erlang, Ruby and Elixir: prompt lines are code, other lines
/// are output (or errors).
fn prompt_console(lexer: &Lexer, text: &[u32], inner: &str) -> Result<Vec<Tok>> {
    let inner = Lexer::new(inner, lexer.options.clone())?;
    let prompt_re = attr_regex(lexer, "_prompt_re")?;
    let elixir = lexer.class.key == "ElixirConsoleLexer";
    let erlang = lexer.class.key == "ErlangShellLexer";
    let mut sess = Session::new();
    let mut in_error = false;
    for m in line_re().find_iter(text) {
        let line = m.as_slice();
        if elixir && line.starts_with(&[0x2A, 0x2A, 0x20]) {
            in_error = true;
            sess.prompt(vec![(0, t::GenericError(), s(&line[..line.len() - 1]))], &line[line.len() - 1..]);
            continue;
        }
        if let Some(pm) = prompt_re.match_at(line, 0, usize::MAX) {
            in_error = false;
            let end = pm.end();
            sess.prompt(vec![(0, t::GenericPrompt(), s(&line[..end]))], &line[end..]);
        } else {
            if !sess.curcode.is_empty() {
                sess.flush(&inner)?;
                sess.insertions.clear();
            }
            let tt = if elixir && in_error {
                t::GenericError()
            } else if erlang && line.starts_with(&[0x2A]) {
                t::GenericTraceback()
            } else {
                t::GenericOutput()
            };
            sess.out.push((m.start(), tt, s(line)));
        }
    }
    sess.flush(&inner)?;
    Ok(sess.out)
}

fn node_console(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let js = Lexer::new("JavascriptLexer", lexer.options.clone())?;
    let mut sess = Session::new();
    for m in line_re().find_iter(text) {
        let line = m.as_slice();
        if line.starts_with(&[0x3E, 0x20]) {
            sess.prompt(vec![(0, t::GenericPrompt(), s(&line[..1])), (1, t::Whitespace(), s(&line[1..2]))], &line[2..]);
        } else if line.starts_with(&[0x2E, 0x2E, 0x2E]) {
            let lead = line.iter().take_while(|c| **c == 0x2E).count();
            sess.prompt(vec![(0, t::GenericPrompt(), s(&line[..lead]))], &line[lead..]);
        } else {
            if !sess.curcode.is_empty() {
                sess.flush(&js)?;
                sess.insertions.clear();
            }
            sess.out.extend(js.get_tokens_unprocessed(line, None)?);
        }
    }
    sess.flush(&js)?;
    Ok(sess.out)
}

fn r_console(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let slexer = Lexer::new("SLexer", lexer.options.clone())?;
    let mut sess = Session::new();
    for m in line_re().find_iter(text) {
        let line = m.as_slice();
        if line.starts_with(&[0x3E]) || line.starts_with(&[0x2B]) {
            let k = line.len().min(2);
            sess.prompt(vec![(0, t::GenericPrompt(), s(&line[..k]))], &line[k..]);
        } else {
            if !sess.curcode.is_empty() {
                sess.flush(&slexer)?;
                sess.insertions.clear();
            }
            sess.out.push((m.start(), t::GenericOutput(), s(line)));
        }
    }
    sess.flush(&slexer)?;
    Ok(sess.out)
}

fn sqlite_console(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    static PROMPT: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let prompt = PROMPT.get_or_init(|| Regex::compile(r"^(?:sqlite|   ...)>(?= )", 0).unwrap());
    let sql = Lexer::new("SqlLexer", lexer.options.clone())?;
    let mut sess = Session::new();
    for m in line_re().find_iter(text) {
        let line = m.as_slice();
        if prompt.match_at(line, 0, usize::MAX).is_some() {
            sess.insertions.push((sess.curcode.len(), vec![(0, t::GenericPrompt(), s(&line[..line.len().min(7)]))]));
            sess.insertions.push((sess.curcode.len(), vec![(7, t::Whitespace(), " ".into())]));
            sess.curcode.extend_from_slice(&line[line.len().min(8)..]);
        } else {
            if !sess.curcode.is_empty() {
                sess.flush(&sql)?;
                sess.insertions.clear();
            }
            let tt = if line.starts_with(&ure::codepoints("SQL error: ")) {
                t::GenericTraceback()
            } else {
                t::GenericOutput()
            };
            sess.out.push((m.start(), tt, s(line)));
        }
    }
    sess.flush(&sql)?;
    Ok(sess.out)
}

/// `ErbLexer.get_tokens_unprocessed`.
fn erb(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let block = attr_regex(lexer, "_block_re")?;
    let ruby = Lexer::new("RubyLexer", lexer.options.clone())?;
    // self._block_re.split(text), reversed so that pop() takes the next piece
    let mut tokens: Vec<Vec<u32>> = Vec::new();
    let mut last = 0;
    for m in block.find_iter(text) {
        tokens.push(text[last..m.start()].to_vec());
        tokens.push(m.group(1).unwrap_or(&[]).to_vec());
        last = m.end();
    }
    tokens.push(text[last..].to_vec());
    tokens.reverse();
    let mut out = Vec::new();
    let mut state = 0;
    let mut idx = 0;
    let is = |v: &[u32], w: &str| s(v) == w;
    loop {
        let Some(tag) = tokens.pop() else { break };
        match state {
            0 => {
                out.push((idx, t::Other(), s(&tag)));
                idx += tag.len();
                state = 1;
            }
            1 => {
                if is(&tag, "<%%") || is(&tag, "%%>") {
                    out.push((idx, t::Other(), s(&tag)));
                    idx += 3;
                    state = 0;
                } else if is(&tag, "<%#") {
                    out.push((idx, t::CommentPreproc(), s(&tag)));
                    let Some(val) = tokens.pop() else { break };
                    out.push((idx + 3, t::Comment(), s(&val)));
                    idx += 3 + val.len();
                    state = 2;
                } else if is(&tag, "<%") || is(&tag, "<%=") || is(&tag, "<%-") {
                    out.push((idx, t::CommentPreproc(), s(&tag)));
                    idx += tag.len();
                    let Some(data) = tokens.pop() else { break };
                    for (r, rt, rv) in ruby.get_tokens_unprocessed(&data, None)? {
                        out.push((r + idx, rt, rv));
                    }
                    idx += data.len();
                    state = 2;
                } else if is(&tag, "%>") || is(&tag, "-%>") {
                    out.push((idx, t::Error(), s(&tag)));
                    idx += tag.len();
                    state = 0;
                } else {
                    if tag.is_empty() {
                        // tag[0] raises IndexError, which ends the lexer
                        break;
                    }
                    out.push((idx, t::CommentPreproc(), s(&tag[..1])));
                    for (r, rt, rv) in ruby.get_tokens_unprocessed(&tag[1..], None)? {
                        out.push((idx + 1 + r, rt, rv));
                    }
                    idx += tag.len();
                    state = 0;
                }
            }
            _ => {
                if is(&tag, "%>") || is(&tag, "-%>") {
                    out.push((idx, t::CommentPreproc(), s(&tag)));
                } else {
                    out.push((idx, t::Other(), s(&tag)));
                }
                idx += tag.len();
                state = 0;
            }
        }
    }
    Ok(out)
}

/// The console lexers of GAP and Julia, which split the text with `splitlines`.
fn splitlines_console(lexer: &Lexer, text: &[u32], julia: bool) -> Result<Vec<Tok>> {
    let inner = Lexer::new(if julia { "JuliaLexer" } else { "GAPLexer" }, lexer.options.clone())?;
    let full = s(text);
    let mut sess = Session::new();
    let mut start = 0;
    let mut output = false;
    let mut error = false;
    let starts = |line: &str, p: &str| line.starts_with(p);
    for line in splitlines_keepends(&full) {
        let cps = ure::codepoints(line);
        let n = cps.len();
        let pre = |k: usize| s(&cps[..k.min(n)]);
        let post = |k: usize| cps[k.min(n)..].to_vec();
        let prompt_len = if julia {
            starts(line, "julia>").then_some(6)
        } else {
            (starts(line, "gap> ") || starts(line, "brk> ")).then_some(5)
        };
        if let Some(k) = prompt_len {
            sess.prompt(vec![(0, t::GenericPrompt(), pre(k))], &post(k));
            output = false;
            error = false;
        } else if julia && (starts(line, "help?>") || starts(line, "shell>")) {
            sess.out.push((start, t::GenericPrompt(), pre(6)));
            sess.out.push((start + 6, t::Text(), s(&post(6))));
            output = false;
            error = false;
        } else if !output && julia && starts(line, "      ") {
            sess.prompt(vec![(0, t::Whitespace(), pre(6))], &post(6));
        } else if !output && !julia && starts(line, "> ") {
            sess.prompt(vec![(0, t::GenericPrompt(), pre(2))], &post(2));
        } else {
            if !sess.curcode.is_empty() {
                sess.flush(&inner)?;
                sess.insertions.clear();
            }
            let err_prefix = if julia { "ERROR: " } else { "Error, " };
            if starts(line, err_prefix) || error {
                sess.out.push((start, t::GenericError(), line.to_string()));
                error = true;
            } else {
                sess.out.push((start, t::GenericOutput(), line.to_string()));
            }
            output = true;
        }
        start += n;
    }
    sess.flush(&inner)?;
    Ok(sess.out)
}

fn matlab_session(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let mlexer = Lexer::new("MatlabLexer", lexer.options.clone())?;
    let mut sess = Session::new();
    let mut continuation = false;
    for m in line_re().find_iter(text) {
        let line = m.as_slice();
        let starts = |p: &str| line.starts_with(&ure::codepoints(p));
        if starts(">> ") {
            sess.prompt(vec![(0, t::GenericPrompt(), s(&line[..3]))], &line[3..]);
        } else if starts(">>") {
            sess.prompt(vec![(0, t::GenericPrompt(), s(&line[..2]))], &line[2..]);
        } else if starts("???") {
            sess.insertions.push((sess.curcode.len(), vec![(0, t::GenericTraceback(), s(line))]));
        } else if continuation && !sess.insertions.is_empty() {
            // `len(insertions[-1][-1][-1])` is the length of a token tuple, which is always 3
            let line_start = 3;
            if line.len() >= line_start && line[..line_start].iter().all(|c| *c == 0x20) {
                sess.prompt(vec![(0, t::GenericPrompt(), s(&line[..line_start]))], &line[line_start..]);
            } else {
                sess.curcode.extend_from_slice(line);
            }
        } else {
            if !sess.curcode.is_empty() {
                sess.flush(&mlexer)?;
                sess.insertions.clear();
            }
            sess.out.push((m.start(), t::GenericOutput(), s(line)));
        }
        let stripped = crate::units::sinks::pygments::engine::strip_ws(line);
        continuation = stripped.ends_with(&[0x2E, 0x2E, 0x2E]);
    }
    sess.flush(&mlexer)?;
    Ok(sess.out)
}

fn psysh_console(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let mut options = lexer.options.clone();
    match options.iter_mut().find(|(k, _)| k == "startinline") {
        Some(slot) => slot.1 = JVal::Bool(true),
        None => options.push(("startinline".into(), JVal::Bool(true))),
    }
    let php = Lexer::new("PhpLexer", options)?;
    let mut sess = Session::new();
    for m in line_re().find_iter(text) {
        let line = m.as_slice();
        let head = s(&line[..line.len().min(4)]);
        let end = line.iter().rposition(|c| !uni::is_space(*c)).map_or(0, |k| k + 1);
        if head == ">>> " || head == "... " {
            sess.prompt(vec![(0, t::GenericPrompt(), head)], &line[4..]);
        } else if s(&line[..end]) == "..." {
            sess.prompt(vec![(0, t::GenericPrompt(), "...".into())], &line[3..]);
        } else {
            if !sess.curcode.is_empty() {
                sess.flush(&php)?;
                sess.insertions.clear();
            }
            sess.out.push((m.start(), t::GenericOutput(), s(line)));
        }
    }
    sess.flush(&php)?;
    Ok(sess.out)
}

fn compiled(cell: &'static std::sync::OnceLock<Regex>, pattern: &str, flags: u32) -> &'static Regex {
    cell.get_or_init(|| Regex::compile(pattern, flags).unwrap())
}

/// `PostgresBase._get_lexer`.
fn postgres_get_lexer(lexer: &Lexer, lang: &str) -> Result<Option<Lexer>> {
    let options = lexer.options.clone();
    let by_name = |name: &str| -> Result<Option<Lexer>> {
        match crate::units::sinks::pygments::get_lexer_by_name(name) {
            Ok(mut lx) => {
                lx.options = options.clone();
                Ok(Some(Lexer::with(lx.class, options.clone())))
            }
            Err(Error::NotImplemented(w)) => Err(Error::NotImplemented(w)),
            Err(_) => Ok(None),
        }
    };
    if uni::str_lower(lang) == "sql" {
        return by_name("postgresql");
    }
    let chars: Vec<char> = lang.chars().collect();
    let mut tries = vec![lang.to_string()];
    let pl = lang.starts_with("pl");
    let u = lang.ends_with('u');
    if pl {
        tries.push(chars[2..].iter().collect());
    }
    if u {
        tries.push(chars[..chars.len() - 1].iter().collect());
    }
    if pl && u {
        tries.push(chars[2.min(chars.len())..chars.len().saturating_sub(1).max(2.min(chars.len()))].iter().collect());
    }
    for name in tries {
        if let Some(lx) = by_name(&name)? {
            return Ok(Some(lx));
        }
    }
    Ok(None)
}

/// `language_callback` of `pygments.lexers.sql`.
fn postgres_language(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    static LANGUAGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static DO: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let language_re = compiled(&LANGUAGE, r"\s+LANGUAGE\s+'?(\w+)'?", ure::IGNORECASE);
    let do_re = compiled(&DO, r"\bDO\b", ure::IGNORECASE);
    let text = lexer.state.borrow().text.clone();
    let (start, end) = (m.start(), m.end());
    let slice = |a: usize, b: usize| -> Vec<u32> { text[a.min(text.len())..b.min(text.len())].to_vec() };
    let mut lx = None;
    let after = slice(end, end + 100);
    if let Some(lm) = language_re.match_at(&after, 0, usize::MAX) {
        lx = postgres_get_lexer(lexer, &lm.group_text(1).unwrap_or_default())?;
    } else {
        let before = slice(start.saturating_sub(100), start);
        if let Some(last) = language_re.find_iter(&before).last() {
            lx = postgres_get_lexer(lexer, &last.group_text(1).unwrap_or_default())?;
        } else {
            let before = slice(start.saturating_sub(25), start);
            if do_re.find_iter(&before).next().is_some() {
                lx = postgres_get_lexer(lexer, "plpgsql")?;
            }
        }
    }
    let delimiter = TokenType::new("Literal.String.Delimiter");
    group_tok(&m, 1, t::String(), out)?;
    group_tok(&m, 2, delimiter, out)?;
    group_tok(&m, 3, t::String(), out)?;
    match lx {
        Some(lx) => {
            let body = m.group(4)?.map(|(_, v)| v).unwrap_or(&[]);
            out.extend(lx.get_tokens_unprocessed(body, None)?);
        }
        None => group_tok(&m, 4, t::String(), out)?,
    }
    group_tok(&m, 5, t::String(), out)?;
    group_tok(&m, 6, delimiter, out)?;
    group_tok(&m, 7, t::String(), out)
}

/// `PostgresConsoleLexer.get_tokens_unprocessed`.
fn postgres_console(lexer: &Lexer, data: &[u32]) -> Result<Vec<Tok>> {
    static PROMPT: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static PSQL: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static END: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    static MESSAGE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re_prompt = compiled(&PROMPT, r#"^(\S.*?)??[=\-\(\$\'\"][#>]"#, 0);
    let re_psql_command = compiled(&PSQL, r"([^\S\n]*)(\\.+?)(\s+)$", 0);
    let re_end_command = compiled(&END, r";\s*(--.*?)?$", 0);
    let re_message = compiled(
        &MESSAGE,
        r"((?:DEBUG|INFO|NOTICE|WARNING|ERROR|FATAL|HINT|DETAIL|CONTEXT|LINE [0-9]+):)(.*?\n)",
        0,
    );
    let sql = Lexer::new("PsqlRegexLexer", lexer.options.clone())?;
    let lines: Vec<&[u32]> = line_re().find_iter(data).map(|m| m.as_slice()).collect();
    let mut index = 0;
    let mut pushed: Option<usize> = None;
    let mut next = |pushed: &mut Option<usize>| -> Option<usize> {
        if let Some(p) = pushed.take() {
            return Some(p);
        }
        let k = (index < lines.len()).then_some(index);
        if k.is_some() {
            index += 1;
        }
        k
    };
    let mut out = Vec::new();
    loop {
        let mut curcode: Vec<u32> = Vec::new();
        let mut insertions: Vec<(usize, Vec<Tok>)> = Vec::new();
        while let Some(k) = next(&mut pushed) {
            let line = lines[k];
            if line.first() == Some(&0x24) && curcode.is_empty() {
                let console = crate::units::sinks::pygments::get_lexer_by_name("console")?;
                let console = Lexer::with(console.class, lexer.options.clone());
                out.extend(console.get_tokens_unprocessed(line, None)?);
                break;
            }
            if let Some(pm) = re_prompt.match_at(line, 0, usize::MAX) {
                insertions.push((curcode.len(), vec![(0, t::GenericPrompt(), pm.text())]));
                curcode.extend_from_slice(&line[pm.end()..]);
            } else {
                curcode.extend_from_slice(line);
            }
            if re_psql_command.match_at(&curcode, 0, usize::MAX).is_some()
                || re_end_command.search(&curcode, 0, usize::MAX).is_some()
            {
                break;
            }
        }
        out.extend(do_insertions(insertions, sql.get_tokens_unprocessed(&curcode, None)?));
        let mut out_token = t::GenericOutput();
        let mut broke = false;
        while let Some(k) = next(&mut pushed) {
            let line = lines[k];
            if re_prompt.match_at(line, 0, usize::MAX).is_some() {
                pushed = Some(k);
                broke = true;
                break;
            }
            if let Some(mm) = re_message.match_at(line, 0, usize::MAX) {
                let g1 = mm.group_text(1).unwrap_or_default();
                if g1.starts_with("ERROR") || g1.starts_with("FATAL") {
                    out_token = t::GenericError();
                }
                out.push((mm.span(1).map_or(0, |x| x.0), t::GenericStrong(), g1));
                out.push((mm.span(2).map_or(0, |x| x.0), out_token, mm.group_text(2).unwrap_or_default()));
            } else {
                out.push((0, out_token, s(line)));
            }
        }
        if !broke {
            return Ok(out);
        }
    }
}

/// `str.istitle`.
fn istitle(v: &str) -> bool {
    let mut cased = false;
    let mut previous_is_cased = false;
    for c in v.chars() {
        if c.is_uppercase() {
            if previous_is_cased {
                return false;
            }
            previous_is_cased = true;
            cased = true;
        } else if c.is_lowercase() {
            if !previous_is_cased {
                return false;
            }
            previous_is_cased = true;
            cased = true;
        } else {
            previous_is_cased = false;
        }
    }
    cased
}

/// `ShenLexer.get_tokens_unprocessed`: `_process_symbols` and `_process_declarations`.
fn shen(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let mappings = attr(lexer, "MAPPINGS")?;
    let builtins_anywhere = attr_set(lexer, "BUILTINS_ANYWHERE")?;
    let declarations = attr_set(lexer, "DECLARATIONS")?;
    let literal = t::Literal();
    // _process_symbols
    let mut symbols = Vec::new();
    let mut opening_paren = false;
    for (i, mut tt, v) in lexer.run_regex(text, None)? {
        if opening_paren && (tt == literal || tt == t::NameVariable()) {
            tt = match mappings.get(&v) {
                Some(JVal::List(parts)) => TokenType::new(&parts.iter().map(JVal::str).collect::<Vec<_>>().join(".")),
                _ => t::NameFunction(),
            };
        } else if tt == literal && builtins_anywhere.contains(&v) {
            tt = t::NameBuiltin();
        }
        opening_paren = v == "(" && tt == t::Punctuation();
        symbols.push((i, tt, v));
    }
    let relevant = |tt: TokenType| {
        tt != t::Text() && tt != t::Whitespace() && tt != t::CommentSingle() && tt != t::CommentMultiline()
    };
    let unbound = || Error::Value("cannot access local variable 'token' where it is not associated with a value".into());
    let mut it = symbols.into_iter();
    let mut out = Vec::new();
    let mut opening_paren = false;
    while let Some((i, tt, v)) = it.next() {
        out.push((i, tt, v.clone()));
        if !relevant(tt) {
            continue;
        }
        if opening_paren && tt == t::Keyword() && declarations.contains(&v) {
            let declaration = v.clone();
            // the first loop of _process_declaration
            let mut cur: Option<Tok> = None;
            for tok in it.by_ref() {
                let rel = relevant(tok.1);
                cur = Some(tok.clone());
                if rel {
                    break;
                }
                out.push(tok);
            }
            let (ci, ct, cv) = cur.ok_or_else(unbound)?;
            match declaration.as_str() {
                "datatype" => {
                    let mut prev_was_colon = false;
                    out.push((ci, if ct == literal { t::KeywordType() } else { ct }, cv));
                    for (ti, mut tt2, tv) in it.by_ref() {
                        if prev_was_colon && tt2 == literal {
                            tt2 = t::KeywordType();
                        }
                        out.push((ti, tt2, tv.clone()));
                        if relevant(tt2) {
                            prev_was_colon = tt2 == literal && tv == ":";
                        }
                    }
                }
                "package" => out.push((ci, if ct == literal { t::NameNamespace() } else { ct }, cv)),
                "define" => {
                    out.push((ci, if ct == literal { t::NameFunction() } else { ct }, cv.clone()));
                    let mut cur = (ci, ct, cv);
                    for tok in it.by_ref() {
                        let rel = relevant(tok.1);
                        cur = tok.clone();
                        if rel {
                            break;
                        }
                        out.push(tok);
                    }
                    let (di, dt, dv) = cur;
                    if dv == "{" && dt == literal {
                        out.push((di, t::Punctuation(), dv));
                        for (si, st, sv) in it.by_ref() {
                            if st == literal && sv == "}" {
                                out.push((si, t::Punctuation(), sv));
                                break;
                            }
                            let st = if st == literal || st == t::NameFunction() {
                                if istitle(&sv) { t::NameVariable() } else { t::KeywordType() }
                            } else {
                                st
                            };
                            out.push((si, st, sv));
                        }
                    } else {
                        out.push((di, dt, dv));
                    }
                }
                _ => out.push((ci, if ct == literal { t::NameFunction() } else { ct }, cv)),
            }
        }
        opening_paren = v == "(" && tt == t::Punctuation();
    }
    Ok(out)
}

/// `Inform6Lexer.get_tokens_unprocessed`.
fn inform6(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let mut out = Vec::new();
    let mut queue: Vec<Tok> = Vec::new();
    let mut count: i64 = -1;
    let mut previous: Option<TokenType> = None;
    let skip = |tt: TokenType| tt.is_in(t::Comment()) || tt.is_in(t::Text());
    for (i, tt, v) in lexer.run_regex(text, None)? {
        if previous == Some(t::NameVariable()) && v == "in" {
            queue = vec![(i, tt, v.clone())];
            count = 2;
        } else if count > 0 {
            if !skip(tt) {
                count -= 1;
            }
            queue.push((i, tt, v.clone()));
        } else {
            if count == 0 {
                if queue.last().is_some_and(|q| q.2 == ")") {
                    queue[0].1 = t::Keyword();
                }
                out.append(&mut queue);
                count = -1;
            }
            out.push((i, tt, v.clone()));
        }
        if !skip(tt) {
            previous = Some(tt);
        }
    }
    out.append(&mut queue);
    Ok(out)
}

/// `Tads3Lexer.get_tokens_unprocessed`.
fn tads3(lexer: &Lexer, text: &[u32], stack: Option<&[String]>) -> Result<Vec<Tok>> {
    let ws = attr(lexer, "_ws_pp")?.str();
    let pp = format!("^{}*#{}*", ws, ws);
    let if_false = Regex::compile(&format!("{}if{}+(0|nil){}*$\n?", pp, ws, ws), 0)?;
    let elif = Regex::compile(&format!("{}el(if|se)\\b", pp), 0)?;
    let ifre = Regex::compile(&format!("{}if", pp), 0)?;
    let endif = Regex::compile(&format!("{}endif\\b", pp), 0)?;
    let mut level = 0;
    let mut out = Vec::new();
    for (i, mut tt, v) in lexer.run_regex(text, stack)? {
        let cps = ure::codepoints(&v);
        let hit = |re: &Regex| re.match_at(&cps, 0, usize::MAX).is_some();
        if level == 0 {
            if tt == t::CommentPreproc() && hit(&if_false) {
                level = 1;
            }
        } else if tt == t::CommentPreproc() {
            if level == 1 && hit(&elif) {
                level = 0;
            } else if hit(&ifre) {
                level += 1;
            } else if hit(&endif) {
                level -= 1;
            }
        } else {
            tt = t::Comment();
        }
        out.push((i, tt, v));
    }
    Ok(out)
}

/// `pygments.scanner.Scanner`.
struct Scanner<'a> {
    data: &'a [u32],
    start_pos: usize,
    pos: usize,
    flags: u32,
    matched: Vec<u32>,
    cache: std::collections::HashMap<&'static str, Regex>,
}

impl<'a> Scanner<'a> {
    fn new(data: &'a [u32], flags: u32) -> Self {
        Scanner { data, start_pos: 0, pos: 0, flags, matched: Vec::new(), cache: Default::default() }
    }

    fn eos(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn regex(&mut self, pattern: &'static str) -> Result<&Regex> {
        if !self.cache.contains_key(pattern) {
            let rx = Regex::compile(pattern, self.flags)?;
            self.cache.insert(pattern, rx);
        }
        Ok(&self.cache[pattern])
    }

    fn test(&mut self, pattern: &'static str) -> Result<bool> {
        let (data, pos) = (self.data, self.pos);
        Ok(self.regex(pattern)?.match_at(data, pos, usize::MAX).is_some())
    }

    fn scan(&mut self, pattern: &'static str) -> Result<bool> {
        let (data, pos) = (self.data, self.pos);
        let Some(m) = self.regex(pattern)?.match_at(data, pos, usize::MAX).map(|m| (m.start(), m.end())) else {
            return Ok(false);
        };
        self.start_pos = m.0;
        self.pos = m.1;
        self.matched = data[m.0..m.1].to_vec();
        Ok(true)
    }

    fn is(&self, text: &str) -> bool {
        s(&self.matched) == text
    }
}

/// `DelphiLexer.get_tokens_unprocessed`; `portugol` selects the variant of `PortugolLexer`.
fn delphi(lexer: &Lexer, text: &[u32], portugol: bool) -> Result<Vec<Tok>> {
    let set = |n: &str| attr_set(lexer, n);
    let (keywords, builtins) = if portugol {
        (set("PORTUGOL_KEYWORDS")?, set("PORTUGOL_BUILTIN_TYPES")?)
    } else {
        (set("keywords")?, set("builtins")?)
    };
    let block_keywords = set("BLOCK_KEYWORDS")?;
    let function_modifiers = set("FUNCTION_MODIFIERS")?;
    let builtin_types = set("BUILTIN_TYPES")?;
    let directives = set("DIRECTIVES")?;
    let asm_instructions = set("ASM_INSTRUCTIONS")?;
    let asm_registers = set("ASM_REGISTERS")?;
    let portugol_types = set("PORTUGOL_BUILTIN_TYPES")?;
    let mut sc = Scanner::new(text, ure::DOTALL | ure::MULTILINE | ure::IGNORECASE);
    let mut stack = vec!["initial"];
    let mut in_function_block = false;
    let mut in_property_block = false;
    let mut was_dot = false;
    let mut next_is_function = false;
    let mut next_is_property = false;
    let mut collect_labels = false;
    let mut block_labels: HashSet<String> = HashSet::new();
    let mut brace = [0i64, 0i64];
    let mut out = Vec::new();
    while !sc.eos() {
        let mut token = t::Error();
        let top = *stack.last().unwrap();
        if top == "initial" {
            if sc.scan(r"\s+")? {
                token = t::Whitespace();
            } else if !portugol && sc.scan(r"\{.*?\}|\(\*.*?\*\)")? {
                token = if sc.matched.first() == Some(&0x24) { t::CommentPreproc() } else { t::CommentMultiline() };
            } else if sc.scan(r"//.*?$")? {
                token = t::CommentSingle();
            } else if portugol && sc.scan(r"(<\-)|(>=)|(<=)|%|<|>|-|\+|\*|\=|(<>)|\/|\.|:|,")? {
                token = t::Operator();
            } else if !portugol && sc.scan(r"[-+*\/=<>:;,.@\^]")? {
                token = t::Operator();
                if collect_labels && sc.is(";") {
                    collect_labels = false;
                }
            } else if sc.scan(r"[\(\)\[\]]+")? {
                token = t::Punctuation();
                next_is_function = false;
                if in_function_block || in_property_block {
                    if sc.is("(") {
                        brace[0] += 1;
                    } else if sc.is(")") {
                        brace[0] -= 1;
                    } else if sc.is("[") {
                        brace[1] += 1;
                    } else if sc.is("]") {
                        brace[1] -= 1;
                    }
                }
            } else if sc.scan(r"[A-Za-z_][A-Za-z_0-9]*")? {
                let name = uni::str_lower(&s(&sc.matched));
                if name == "result" {
                    token = t::NameBuiltinPseudo();
                } else if keywords.contains(&name) {
                    token = t::Keyword();
                    if portugol {
                        if name == "funcao" || name == "procedimento" {
                            in_function_block = true;
                            next_is_function = true;
                        }
                    } else {
                        if (in_function_block || in_property_block)
                            && block_keywords.contains(&name)
                            && brace[0] <= 0
                            && brace[1] <= 0
                        {
                            in_function_block = false;
                            in_property_block = false;
                            brace = [0, 0];
                            block_labels.clear();
                        }
                        if name == "label" || name == "goto" {
                            collect_labels = true;
                        } else if name == "asm" {
                            stack.push("asm");
                        } else if name == "property" {
                            in_property_block = true;
                            next_is_property = true;
                        } else if matches!(name.as_str(), "procedure" | "operator" | "function" | "constructor" | "destructor") {
                            in_function_block = true;
                            next_is_function = true;
                        }
                    }
                } else if !portugol && in_function_block && function_modifiers.contains(&name) {
                    token = t::KeywordPseudo();
                } else if !portugol && in_property_block && (name == "read" || name == "write") {
                    token = t::KeywordPseudo();
                    next_is_function = true;
                } else if next_is_function {
                    if !portugol && sc.test(r"\s*\.\s*")? {
                        token = t::NameClass();
                    } else {
                        token = t::NameFunction();
                        next_is_function = false;
                        if portugol {
                            block_labels.insert(name.clone());
                        }
                    }
                } else if !portugol && next_is_property {
                    token = TokenType::new("Name.Property");
                    next_is_property = false;
                } else if !portugol && collect_labels {
                    token = t::NameLabel();
                    block_labels.insert(name.clone());
                } else if block_labels.contains(&name) {
                    token = t::NameLabel();
                } else if portugol && portugol_types.contains(&name) {
                    token = t::KeywordType();
                } else if !portugol && builtin_types.contains(&name) {
                    token = t::KeywordType();
                } else if !portugol && directives.contains(&name) {
                    token = t::KeywordPseudo();
                } else if !portugol && !was_dot && builtins.contains(&name) {
                    token = t::NameBuiltin();
                } else {
                    token = t::Name();
                }
            } else if portugol && sc.scan("\"")? {
                token = t::String();
                stack.push("string");
            } else if !portugol && sc.scan("'")? {
                token = t::String();
                stack.push("string");
            } else if !portugol && sc.scan(r"\#(\d+|\$[0-9A-Fa-f]+)")? {
                token = TokenType::new("Literal.String.Char");
            } else if !portugol && sc.scan(r"\$[0-9A-Fa-f]+")? {
                token = t::NumberHex();
            } else if sc.scan(r"\d+(?![eE]|\.[^.])")? {
                token = t::NumberInteger();
            } else if sc.scan(r"\d+(\.\d+([eE][+-]?\d+)?|[eE][+-]?\d+)")? {
                token = t::NumberFloat();
            } else {
                if stack.len() > 1 {
                    stack.pop();
                }
                sc.scan(".")?;
            }
        } else if top == "string" {
            let (quote, rest): (&'static str, &'static str) = if portugol { ("\"", "[^\"]*") } else { ("'", "[^']*") };
            if sc.scan("''")? {
                token = t::StringEscape();
            } else if sc.scan(quote)? {
                token = t::String();
                stack.pop();
            } else if sc.scan(rest)? {
                token = t::String();
            } else {
                sc.scan(".")?;
                stack.pop();
            }
        } else if !portugol && top == "asm" {
            if sc.scan(r"\s+")? {
                token = t::Whitespace();
            } else if sc.scan("end")? {
                token = t::Keyword();
                stack.pop();
            } else if sc.scan(r"\{.*?\}|\(\*.*?\*\)")? {
                token = if sc.matched.first() == Some(&0x24) { t::CommentPreproc() } else { t::CommentMultiline() };
            } else if sc.scan(r"//.*?$")? {
                token = t::CommentSingle();
            } else if sc.scan("'")? {
                token = t::String();
                stack.push("string");
            } else if sc.scan(r"@@[A-Za-z_][A-Za-z_0-9]*")? {
                token = t::NameLabel();
            } else if sc.scan(r"[A-Za-z_][A-Za-z_0-9]*")? {
                let name = uni::str_lower(&s(&sc.matched));
                token = if asm_instructions.contains(&name) {
                    t::Keyword()
                } else if asm_registers.contains(&name) {
                    t::NameBuiltin()
                } else {
                    t::Name()
                };
            } else if sc.scan(r"[-+*\/=<>:;,.@\^]+")? {
                token = t::Operator();
            } else if sc.scan(r"[\(\)\[\]]+")? {
                token = t::Punctuation();
            } else if sc.scan(r"\$[0-9A-Fa-f]+")? {
                token = t::NumberHex();
            } else if sc.scan(r"\d+(?![eE]|\.[^.])")? {
                token = t::NumberInteger();
            } else if sc.scan(r"\d+(\.\d+([eE][+-]?\d+)?|[eE][+-]?\d+)")? {
                token = t::NumberFloat();
            } else {
                sc.scan(".")?;
                stack.pop();
            }
        }
        if !portugol && !crate::units::sinks::pygments::engine::strip_ws(&sc.matched).is_empty() {
            was_dot = sc.is(".");
        }
        out.push((sc.start_pos, token, s(&sc.matched)));
    }
    Ok(out)
}

/// `LiterateLexer.get_tokens_unprocessed`.
fn literate(lexer: &Lexer, text: &[u32], base: &str) -> Result<Vec<Tok>> {
    let baselexer = Lexer::new(base, lexer.options.clone())?;
    let forced = (lexer.class.key == "LiterateAgdaLexer").then(|| JVal::Str(ure::codepoints("latex")));
    let style = match forced.as_ref().or_else(|| get_opt(&lexer.options, "litstyle")) {
        Some(v) => v.str(),
        None => {
            let lead = text.iter().position(|c| !uni::is_space(*c)).map(|k| text[k]);
            match lead {
                None | Some(0x25) | Some(0x5C) => "latex".to_string(),
                _ => "bird".to_string(),
            }
        }
    };
    let mut code: Vec<u32> = Vec::new();
    let mut insertions: Vec<(usize, Vec<Tok>)> = Vec::new();
    let lstrip = |l: &[u32]| -> Vec<u32> {
        let k = l.iter().position(|c| !uni::is_space(*c)).unwrap_or(l.len());
        l[k..].to_vec()
    };
    if style == "bird" {
        let bird = attr_regex(lexer, "bird_re")?;
        for m in line_re().find_iter(text) {
            let line = m.as_slice();
            if let Some(bm) = bird.match_at(line, 0, usize::MAX) {
                insertions.push((code.len(), vec![(0, t::CommentSpecial(), bm.group_text(1).unwrap_or_default())]));
                code.extend_from_slice(bm.group(2).unwrap_or(&[]));
            } else {
                insertions.push((code.len(), vec![(0, t::Text(), s(line))]));
            }
        }
    } else {
        let tex = Lexer::new("TexLexer", lexer.options.clone())?;
        let begin = ure::codepoints("\\begin{code}");
        let end = ure::codepoints("\\end{code}");
        let mut codelines = false;
        let mut latex: Vec<u32> = Vec::new();
        for m in line_re().find_iter(text) {
            let line = m.as_slice();
            if codelines {
                if lstrip(line).starts_with(&end) {
                    codelines = false;
                    latex.extend_from_slice(line);
                } else {
                    code.extend_from_slice(line);
                }
            } else if lstrip(line).starts_with(&begin) {
                codelines = true;
                latex.extend_from_slice(line);
                insertions.push((code.len(), tex.get_tokens_unprocessed(&latex, None)?));
                latex.clear();
            } else {
                latex.extend_from_slice(line);
            }
        }
        insertions.push((code.len(), tex.get_tokens_unprocessed(&latex, None)?));
    }
    Ok(do_insertions(insertions, baselexer.get_tokens_unprocessed(&code, None)?))
}

/// `TerraformLexer.heredoc_callback`.
fn terraform_heredoc(m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    let heredoc = TokenType::new("Literal.String.Heredoc");
    let delimiter = TokenType::new("Literal.String.Delimiter");
    group_tok(&m, 1, t::Operator(), out)?;
    group_tok(&m, 2, delimiter, out)?;
    let (start3, g3) = m.group(3)?.ok_or_else(|| Error::NotImplemented("a token without a value".into()))?;
    ctx.pos = start3;
    ctx.end = start3 + g3.len();
    out.push((ctx.pos, heredoc, s(g3)));
    ctx.pos = m.end();
    let hdname = group_str(&m, 2)?;
    let text = m.subject();
    let mut lines: Vec<(usize, usize)> = Vec::new();
    let mut found = false;
    for lm in line_re().find_iter_from(text, ctx.pos) {
        let check = crate::units::sinks::pygments::engine::strip_ws(lm.as_slice());
        if s(check) == hdname {
            for (a, b) in &lines {
                out.push((*a, heredoc, s(&text[*a..*b])));
            }
            out.push((lm.start(), delimiter, lm.text()));
            ctx.pos = lm.end();
            found = true;
            break;
        }
        lines.push((lm.start(), lm.end()));
    }
    if !found {
        for (a, b) in &lines {
            out.push((*a, t::Error(), s(&text[*a..*b])));
        }
    }
    ctx.end = text.len();
    Ok(())
}

fn line_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::compile(".*?\n", 0).unwrap())
}

fn makefile(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let special = attr_regex(lexer, "r_special")?;
    let comment = attr_regex(lexer, "r_comment")?;
    let base = Lexer::new("BaseMakefileLexer", lexer.options.clone())?;
    let text = ure::to_string(text);
    let mut ins: Vec<(usize, Vec<Tok>)> = Vec::new();
    let mut done: Vec<u32> = Vec::new();
    let mut backslashflag = false;
    for line in splitlines_keepends(&text) {
        let cps = ure::codepoints(line);
        if special.match_at(&cps, 0, usize::MAX).is_some() || backslashflag {
            ins.push((done.len(), vec![(0, t::CommentPreproc(), line.to_string())]));
            let stripped = crate::units::sinks::pygments::engine::strip_ws(&cps);
            backslashflag = stripped.last() == Some(&0x5C);
        } else if comment.match_at(&cps, 0, usize::MAX).is_some() {
            ins.push((done.len(), vec![(0, t::Comment(), line.to_string())]));
        } else {
            done.extend_from_slice(&cps);
        }
    }
    Ok(do_insertions(ins, base.get_tokens_unprocessed(&done, None)?))
}

/// `get_choice_opt(options, name, allowed, default, normcase)`.
fn choice_opt(lexer: &Lexer, name: &str, allowed: &[&str], default: &str, normcase: bool) -> Result<String> {
    let mut value = match get_opt(&lexer.options, name) {
        Some(v) => v.str(),
        None => default.to_string(),
    };
    if normcase {
        value = uni::str_lower(&value);
    }
    if !allowed.contains(&value.as_str()) {
        return Err(Error::Value(format!(
            "Value for option {} must be one of {}",
            name,
            allowed.join(", ")
        )));
    }
    Ok(value)
}

/// The port of `get_tokens_unprocessed` as defined by the class `owner`, applied to `lexer`.
pub fn get_tokens_unprocessed(owner: &str, lexer: &Lexer, text: &[u32], stack: Option<&[String]>) -> Option<Result<Vec<Tok>>> {
    Some(match owner {
        "TextLexer" => Ok(vec![(0, t::Text(), ure::to_string(text))]),
        "OutputLexer" => Ok(vec![(0, t::GenericOutput(), ure::to_string(text))]),
        "JsonLexer" => Ok(json::json(text)),
        "JsonLdLexer" => Ok(json::json_ld(text)),
        "CFamilyLexer" => cfamily(lexer, text, stack),
        "ArduinoLexer" => cfamily(lexer, text, stack).and_then(|toks| {
            remap_by_sets(lexer, toks, None, &[
                ("structure", t::NameBuiltin()),
                ("operators", t::Operator()),
                ("variables", t::KeywordReserved()),
                ("suppress_highlight", t::Name()),
                ("functions", t::NameFunction()),
            ])
        }),
        "CudaLexer" => cfamily(lexer, text, stack).and_then(|toks| {
            remap_by_sets(lexer, toks, Some(t::Name()), &[
                ("variable_qualifiers", t::KeywordType()),
                ("vector_types", t::KeywordType()),
                ("variables", t::NameBuiltin()),
                ("execution_confs", t::KeywordPseudo()),
                ("function_qualifiers", t::KeywordReserved()),
                ("functions", t::NameFunction()),
            ])
        }),
        "FreeFemLexer" => cfamily(lexer, text, stack).and_then(|toks| {
            remap_by_sets(lexer, toks, None, &[
                ("operators", t::Operator()),
                ("types", t::KeywordType()),
                ("fespaces", t::NameClass()),
                ("preprocessor", t::CommentPreproc()),
                ("keywords", t::KeywordReserved()),
                ("functions", t::NameFunction()),
                ("parameters", t::KeywordPseudo()),
                ("suppress_highlight", t::Name()),
            ])
        }),
        "GeneratedObjectiveCVariant" => cfamily(lexer, text, stack).and_then(cocoa),
        "SwiftLexer" => lexer.run_regex(text, None).and_then(cocoa),
        "AspectJLexer" => (|| {
            let kw = attr_set(lexer, "aj_keywords")?;
            let inter = attr_set(lexer, "aj_inter_type")?;
            let ann = attr_set(lexer, "aj_inter_type_annotation")?;
            let mut out = Vec::new();
            for (i, tt, v) in lexer.run_regex(text, None)? {
                if tt == t::Name() && kw.contains(&v) {
                    out.push((i, t::Keyword(), v));
                } else if tt == t::NameLabel() && inter.contains(&v) {
                    let chars: Vec<char> = v.chars().collect();
                    let (head, last) = chars.split_at(chars.len() - 1);
                    out.push((i, t::Keyword(), head.iter().collect()));
                    out.push((i, t::Operator(), last.iter().collect()));
                } else if tt == t::NameDecorator() && ann.contains(&v) {
                    out.push((i, t::Keyword(), v));
                } else {
                    out.push((i, tt, v));
                }
            }
            Ok(out)
        })(),
        "AsymptoteLexer" => (|| {
            let f = global_set("pygments.lexers._asy_builtins:ASYFUNCNAME")?;
            let var = global_set("pygments.lexers._asy_builtins:ASYVARNAME")?;
            Ok(remap(lexer.run_regex(text, None)?, |tt, v| {
                if tt != t::Name() {
                    None
                } else if f.contains(v) {
                    Some(t::NameFunction())
                } else if var.contains(v) {
                    Some(t::NameVariable())
                } else {
                    None
                }
            }))
        })(),
        "CryptolLexer" => lexer
            .run_regex(text, Some(&root_stack(None)))
            .and_then(|toks| remap_by_sets(lexer, toks, Some(t::Name()), &[("EXTRA_KEYWORDS", t::NameBuiltin())])),
        "NumPyLexer" => lexer
            .run_regex(text, None)
            .and_then(|toks| remap_by_sets(lexer, toks, Some(t::Name()), &[("EXTRA_KEYWORDS", t::KeywordPseudo())])),
        "DylanLexer" => (|| {
            let sets = [
                (attr_set(lexer, "builtins")?, t::NameBuiltin()),
                (attr_set(lexer, "keywords")?, t::Keyword()),
                (attr_set(lexer, "functions")?, t::NameBuiltin()),
                (attr_set(lexer, "operators")?, t::Operator()),
            ];
            Ok(remap(lexer.run_regex(text, None)?, |tt, v| {
                if tt != t::Name() {
                    return None;
                }
                let lower = uni::str_lower(v);
                sets.iter().find(|(s, _)| s.contains(&lower)).map(|(_, nt)| *nt)
            }))
        })(),
        "EmacsLispLexer" => lexer.run_regex(text, Some(&root_stack(None))).and_then(|toks| {
            remap_by_sets(lexer, toks, Some(t::NameVariable()), &[
                ("builtin_function", t::NameFunction()),
                ("special_forms", t::Keyword()),
                ("error_keywords", t::NameException()),
                ("builtin_function_highlighted", t::NameBuiltin()),
                ("macros", t::NameBuiltin()),
                ("lambda_list_keywords", t::KeywordPseudo()),
            ])
        }),
        "CommonLispLexer" => lexer.run_regex(text, Some(&root_stack(None))).and_then(|toks| {
            remap_by_sets(lexer, toks, Some(t::NameVariable()), &[
                ("builtin_function", t::NameBuiltin()),
                ("special_forms", t::Keyword()),
                ("macros", t::NameBuiltin()),
                ("lambda_list_keywords", t::Keyword()),
                ("declarations", t::Keyword()),
                ("builtin_types", t::KeywordType()),
                ("builtin_classes", t::NameClass()),
            ])
        }),
        "ElixirLexer" => lexer.run_regex(text, None).and_then(|toks| {
            remap_by_sets(lexer, toks, Some(t::Name()), &[
                ("KEYWORD", t::Keyword()),
                ("KEYWORD_OPERATOR", t::OperatorWord()),
                ("BUILTIN", t::Keyword()),
                ("BUILTIN_DECLARATION", t::KeywordDeclaration()),
                ("BUILTIN_NAMESPACE", t::KeywordNamespace()),
                ("CONSTANT", t::NameConstant()),
                ("PSEUDO_VAR", t::NameBuiltinPseudo()),
            ])
        }),
        "LuaLexer" => lua(lexer, text),
        "LuauLexer" => luau(lexer, text),
        "MoonScriptLexer" => lua(lexer, text).map(|toks| {
            remap(toks, |tt, v| (tt == t::Punctuation() && v == ".").then(t::Operator))
        }),
        "PhpLexer" => (|| {
            let mut startinline = lexer.bool_opt("startinline", false)?;
            if let Some(v) = get_opt(&lexer.options, "_startinline") {
                startinline = v.truthy();
            }
            let functions = attr_set(lexer, "_functions")?;
            let stack = root_stack(startinline.then_some("php"));
            Ok(remap(lexer.run_regex(text, Some(&stack))?, |tt, v| {
                (tt == t::NameOther() && functions.contains(v)).then(t::NameBuiltin)
            }))
        })(),
        "SchemeLexer" => scheme(lexer, text),
        "LilyPondLexer" => (|| {
            let functions = global_set("pygments.lexers._lilypond_builtins:scheme_functions")?;
            Ok(remap(scheme(lexer, text)?, |tt, v| {
                if tt == t::NameFunction() || tt == t::NameVariable() {
                    functions.contains(v).then(|| TokenType::new("Name.Builtin.SchemeFunction"))
                } else if tt == t::NameBuiltin() {
                    Some(TokenType::new("Name.Builtin.SchemeBuiltin"))
                } else {
                    None
                }
            }))
        })(),
        "SlurmBashLexer" => (|| {
            let extra = attr_set(lexer, "EXTRA_KEYWORDS")?;
            Ok(remap(lexer.run_regex(text, None)?, |tt, v| {
                if tt == t::Text() && extra.contains(v) {
                    Some(t::NameBuiltin())
                } else if tt == t::CommentSingle() && v.contains("SBATCH") {
                    Some(t::KeywordPseudo())
                } else {
                    None
                }
            }))
        })(),
        "SourcePawnLexer" => (|| {
            let sm = get_bool_opt(&lexer.options, "sourcemod", true)?;
            let types = attr_set(lexer, "SM_TYPES")?;
            let functions = attr_set(lexer, "_functions")?;
            Ok(remap(lexer.run_regex(text, None)?, |tt, v| {
                if tt != t::Name() || !sm {
                    None
                } else if types.contains(v) {
                    Some(t::KeywordType())
                } else if functions.contains(v) {
                    Some(t::NameBuiltin())
                } else {
                    None
                }
            }))
        })(),
        "TypstLexer" => (|| {
            let start = choice_opt(lexer, "start", &["markup", "code", "math"], "markup", true)?;
            let stack = root_stack((start != "markup").then_some(start.as_str()));
            lexer.run_regex(text, Some(&stack))
        })(),
        "VimLexer" => (|| {
            let globals = &data().globals;
            let get = |n: &str| -> Result<&'static [JVal]> {
                globals
                    .get(&format!("pygments.lexers._vim_builtins:{}", n))
                    .map(JVal::list)
                    .ok_or_else(|| Error::NotImplemented(format!("vim builtins {} are not dumped", n)))
            };
            let (cmd, opt, aut) = (get("command")?, get("option")?, get("auto")?);
            Ok(remap(lexer.run_regex(text, None)?, |tt, v| {
                if tt != t::NameOther() {
                    None
                } else if vim_is_in(v, cmd) {
                    Some(t::Keyword())
                } else if vim_is_in(v, opt) || vim_is_in(v, aut) {
                    Some(t::NameBuiltin())
                } else {
                    Some(t::Text())
                }
            }))
        })(),
        "XsltLexer" => (|| {
            static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let re = RE.get_or_init(|| Regex::compile("</?xsl:([^>]*)/?>?", 0).unwrap());
            let extra = attr_set(lexer, "EXTRA_KEYWORDS")?;
            Ok(remap(lexer.run_regex(text, None)?, |tt, v| {
                if tt != t::NameTag() {
                    return None;
                }
                let cps = ure::codepoints(v);
                let m = re.match_at(&cps, 0, usize::MAX)?;
                extra.contains(&m.group_text(1).unwrap_or_default()).then(t::Keyword)
            }))
        })(),
        "GosuTemplateLexer" => Lexer::new("GosuLexer", Vec::new())
            .and_then(|gosu| gosu.run_regex(text, Some(&["templateText".to_string()]))),
        "LassoLexer" => (|| {
            let builtins_on = lexer.bool_opt("builtinshighlighting", true)?;
            let empty = HashSet::new();
            let (builtins, members) = if builtins_on {
                (attr_set(lexer, "_builtins")?, attr_set(lexer, "_members")?)
            } else {
                (&empty, &empty)
            };
            let delimiters = lexer.bool_opt("requiredelimiters", false)?;
            let stack = root_stack(delimiters.then_some("delimiters"));
            let member = t::NameOther().child("Member");
            Ok(remap(lexer.run_regex(text, Some(&stack))?, |tt, v| {
                let lower = uni::str_lower(v);
                let hit = (tt == t::NameOther() && builtins.contains(&lower))
                    || (tt == member && members.contains(lower.trim_end_matches('=')));
                hit.then(t::NameBuiltin)
            }))
        })(),
        "DylanConsoleLexer" => prompt_console(lexer, text, "DylanLexer"),
        "ErlangShellLexer" => prompt_console(lexer, text, "ErlangLexer"),
        "ElixirConsoleLexer" => prompt_console(lexer, text, "ElixirLexer"),
        "RubyConsoleLexer" => prompt_console(lexer, text, "RubyLexer"),
        "NodeConsoleLexer" => node_console(lexer, text),
        "RConsoleLexer" => r_console(lexer, text),
        "SqliteConsoleLexer" => sqlite_console(lexer, text),
        "ErbLexer" => erb(lexer, text),
        "LiterateHaskellLexer" | "LiterateLexer" if lexer.class.key == "LiterateHaskellLexer" => literate(lexer, text, "HaskellLexer"),
        "LiterateLexer" => match lexer.class.key.as_str() {
            "LiterateAgdaLexer" => literate(lexer, text, "AgdaLexer"),
            "LiterateCryptolLexer" => literate(lexer, text, "CryptolLexer"),
            "LiterateIdrisLexer" => literate(lexer, text, "IdrisLexer"),
            "LiterateHaskellLexer" => literate(lexer, text, "HaskellLexer"),
            _ => return None,
        },
        "GAPConsoleLexer" => splitlines_console(lexer, text, false),
        "JuliaConsoleLexer" => splitlines_console(lexer, text, true),
        "PsyshConsoleLexer" => psysh_console(lexer, text),
        "ShenLexer" => shen(lexer, text),
        "DelphiLexer" => lexer.bool_opt("portugol", false).and_then(|p| delphi(lexer, text, p)),
        "PortugolLexer" => {
            let mut options = lexer.options.clone();
            options.push(("portugol".into(), JVal::Bool(true)));
            Lexer::new("DelphiLexer", options).and_then(|d| delphi(&d, text, true))
        }
        "Inform6Lexer" => inform6(lexer, text),
        "Inform6TemplateLexer" => {
            let default = vec!["+i6t-root".to_string()];
            lexer.run_regex(text, Some(stack.unwrap_or(&default)))
        }
        "Tads3Lexer" => tads3(lexer, text, stack),
        "CheetahPythonLexer" => Lexer::new("PythonLexer", lexer.options.clone())
            .and_then(|py| py.get_tokens_unprocessed(text, None))
            .map(|toks| remap(toks, |tt, v| (tt == t::Error() && v == "$").then(t::CommentPreproc))),
        "PostgresConsoleLexer" => postgres_console(lexer, text),
        "PostgresBase" => {
            lexer.state.borrow_mut().text = text.to_vec();
            lexer.run_regex(text, stack)
        }
        "MatlabSessionLexer" => matlab_session(lexer, text),
        "HttpLexer" => {
            lexer.state.borrow_mut().content_type = None;
            lexer.run_regex(text, stack)
        }
        "YamlLexer" => {
            let mut ctx = Ctx::new(text.len(), 0, vec!["root".to_string()]);
            lexer.run_extended(text, &mut ctx)
        }
        "ShellSessionBaseLexer" => shell_session(lexer, text),
        "MakefileLexer" => makefile(lexer, text),
        "Modula2Lexer" => modula2(lexer, text),
        "SnowballLexer" => {
            {
                let mut st = lexer.state.borrow_mut();
                st.snowball_start = None;
                st.snowball_end = None;
            }
            lexer.run_table(text, stack)
        }
        "RobotFrameworkLexer" => super::robot::robot(text),
        "TNTLexer" => super::tnt::tnt(lexer, text),
        _ => return None,
    })
}

/// Whether a callback of a token table is ported.
pub fn has_callback(name: &str) -> bool {
    matches!(
        name,
        "SchemeLexer.decimal_cb"
            | "MarkdownLexer._handle_codeblock"
            | "RubyLexer.heredoc_callback"
            | "CrystalLexer.heredoc_callback"
            | "TerraformLexer.heredoc_callback"
            | "RubyLexer.gen_rubystrings_rules.<locals>.intp_regex_callback"
            | "RubyLexer.gen_rubystrings_rules.<locals>.intp_string_callback"
    ) || name.starts_with("YamlLexer.")
        || name.strip_prefix("XQueryLexer.").is_some_and(|n| XQUERY_CALLBACKS.contains(&n))
        || matches!(
            name,
            "CsoundOrchestraLexer.opcode_name_callback"
                | "CsoundOrchestraLexer.name_callback"
                | "HaxeLexer.preproc_callback"
                | "Perl6Lexer.brackets_callback.<locals>.callback"
                | "Perl6Lexer.opening_brace_callback"
                | "Perl6Lexer.closing_brace_callback"
                | "Perl6Lexer.embedded_perl6_callback"
                | "SnowballLexer._string.<locals>.callback"
                | "SnowballLexer._stringescapes"
        )
        || name.starts_with("MIMELexer.")
        || matches!(
            name,
            "HttpLexer.header_callback"
                | "HttpLexer.continuous_header_callback"
                | "HttpLexer.content_callback"
                | "EmailHeaderLexer.get_x_header_tokens"
                | "_indentation"
                | "_starts_block.<locals>.callback"
                | "RebolLexer.word_callback"
                | "RedLexer.word_callback"
                | "SMLLexer.long_id_callback"
                | "SMLLexer.end_id_callback"
                | "SMLLexer.id_callback"
                | "Dasm16Lexer.guess_identifier"
                | "UrbiscriptLexer.blob_callback"
                | "MapleLexer.delayed_callback"
                | "FortranFixedLexer._lex_fortran"
                | "NotmuchLexer._highlight_code"
                | "BibTeXLexer.open_brace_callback"
                | "BibTeXLexer.close_brace_callback"
                | "language_callback"
                | "RstLexer._handle_sourcecode"
                | "TiddlyWiki5Lexer._handle_codeblock"
                | "TiddlyWiki5Lexer._handle_cssblock"
                | "WikitextLexer.handle_syntaxhighlight"
                | "WikitextLexer.handle_score"
                | "ArturoLexer.handle_annotated_strings"
                | "SlashLanguageLexer.right_angle_bracket"
        )
}

fn closure_token(closure: &JVal, name: &str) -> Result<TokenType> {
    match closure.get(name) {
        Some(JVal::List(parts)) => Ok(TokenType::new(&parts.iter().map(JVal::str).collect::<Vec<_>>().join("."))),
        _ => Err(Error::NotImplemented(format!("closure variable {} is not dumped", name))),
    }
}

fn closure_bool(closure: &JVal, name: &str) -> bool {
    closure.get(name).is_some_and(JVal::truthy)
}

fn pop_state(ctx: &mut Ctx) -> Result<()> {
    ctx.stack.pop().map(|_| ()).ok_or_else(|| Error::Index("pop from empty list".into()))
}

/// The callbacks that the factory functions of `YamlLexer` create.
fn yaml(name: &str, closure: &JVal, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    let text = m.text();
    let n = text.len() as i64;
    let kind = name.trim_start_matches("YamlLexer.").trim_end_matches(".<locals>.callback");
    match kind {
        "something" => {
            let tc = closure_token(closure, "token_class")?;
            if text.is_empty() {
                return Ok(());
            }
            out.push((m.start(), tc, s(text)));
            ctx.pos = m.end();
        }
        "reset_indent" => {
            let tc = closure_token(closure, "token_class")?;
            ctx.indent_stack.clear();
            ctx.indent = -1;
            ctx.next_indent = 0;
            ctx.block_scalar_indent = None;
            out.push((m.start(), tc, s(text)));
            ctx.pos = m.end();
        }
        "save_indent" => {
            let tc = closure_token(closure, "token_class")?;
            let mut body: &[u32] = text;
            let mut extra: &[u32] = &[];
            if closure_bool(closure, "start") {
                ctx.next_indent = n;
                if ctx.next_indent < ctx.indent {
                    while ctx.next_indent < ctx.indent {
                        ctx.indent = ctx.indent_stack.pop().ok_or_else(|| Error::Index("pop from empty list".into()))?;
                    }
                    if ctx.next_indent > ctx.indent {
                        let k = ctx.indent as isize;
                        extra = crate::units::sinks::pygments::engine::py_slice(text, k, None);
                        body = crate::units::sinks::pygments::engine::py_slice(text, 0, Some(k));
                    }
                }
            } else {
                ctx.next_indent += n;
            }
            if !body.is_empty() {
                out.push((m.start(), tc, s(body)));
            }
            if !extra.is_empty() {
                out.push((m.start() + body.len(), tc.child("Error"), s(extra)));
            }
            ctx.pos = m.end();
        }
        "set_indent" => {
            let tc = closure_token(closure, "token_class")?;
            if ctx.indent < ctx.next_indent {
                ctx.indent_stack.push(ctx.indent);
                ctx.indent = ctx.next_indent;
            }
            if !closure_bool(closure, "implicit") {
                ctx.next_indent += n;
            }
            out.push((m.start(), tc, s(text)));
            ctx.pos = m.end();
        }
        "set_block_scalar_indent" => {
            let tc = closure_token(closure, "token_class")?;
            ctx.block_scalar_indent = None;
            if text.is_empty() {
                return Ok(());
            }
            if let Some((_, inc)) = m.group(1)? {
                if !inc.is_empty() {
                    let current = ctx.indent.max(0);
                    let inc: i64 = s(inc).trim().parse().map_err(|_| Error::Value("invalid literal for int()".into()))?;
                    ctx.block_scalar_indent = Some(current + inc);
                }
            }
            out.push((m.start(), tc, s(text)));
            ctx.pos = m.end();
        }
        "parse_block_scalar_empty_line" => {
            let itc = closure_token(closure, "indent_token_class")?;
            let ctc = closure_token(closure, "content_token_class")?;
            match ctx.block_scalar_indent {
                Some(b) if n > b => {
                    let k = b as isize;
                    let indentation = crate::units::sinks::pygments::engine::py_slice(text, 0, Some(k));
                    let content = crate::units::sinks::pygments::engine::py_slice(text, k, None);
                    out.push((m.start(), itc, s(indentation)));
                    out.push(((m.start() as i64 + b) as usize, ctc, s(content)));
                }
                _ => {
                    if !text.is_empty() {
                        out.push((m.start(), itc, s(text)));
                    }
                }
            }
            ctx.pos = m.end();
        }
        "parse_block_scalar_indent" => {
            let tc = closure_token(closure, "token_class")?;
            match ctx.block_scalar_indent {
                None => {
                    if n <= ctx.indent.max(0) {
                        pop_state(ctx)?;
                        pop_state(ctx)?;
                        return Ok(());
                    }
                    ctx.block_scalar_indent = Some(n);
                }
                Some(b) => {
                    if n < b {
                        pop_state(ctx)?;
                        pop_state(ctx)?;
                        return Ok(());
                    }
                }
            }
            if !text.is_empty() {
                out.push((m.start(), tc, s(text)));
                ctx.pos = m.end();
            }
        }
        "parse_plain_scalar_indent" => {
            let tc = closure_token(closure, "token_class")?;
            if n <= ctx.indent {
                pop_state(ctx)?;
                pop_state(ctx)?;
                return Ok(());
            }
            if !text.is_empty() {
                out.push((m.start(), tc, s(text)));
                ctx.pos = m.end();
            }
        }
        _ => return Err(Error::NotImplemented(format!("the Pygments callback {} is not ported", name))),
    }
    Ok(())
}

fn group_tok(m: &M, i: usize, tt: TokenType, out: &mut Vec<Tok>) -> Result<()> {
    match m.group(i)? {
        Some((s, v)) => out.push((s, tt, ure::to_string(v))),
        // Python yields `(-1, tt, None)` for a group that did not take part in the match
        None => return Err(Error::NotImplemented("a token without a value".into())),
    }
    Ok(())
}

fn need_ctx(ctx: Option<&mut Ctx>) -> Result<&mut Ctx> {
    ctx.ok_or_else(|| Error::Type("missing 1 required positional argument: 'ctx'".into()))
}

/// `RubyLexer.heredoc_callback`.
/// `CrystalLexer.heredoc_callback` differs in what is tolerant and in the position after an
/// unterminated heredoc.
fn ruby_heredoc(lexer: &Lexer, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>, crystal: bool) -> Result<()> {
    let g = |i: usize| -> Result<(usize, Vec<u32>)> {
        m.group(i)?.map(|(s, v)| (s, v.to_vec())).ok_or_else(|| Error::NotImplemented("a token without a value".into()))
    };
    group_tok(&m, 1, t::Operator(), out)?;
    let heredoc = TokenType::new("Literal.String.Heredoc");
    let delimiter = TokenType::new("Literal.String.Delimiter");
    group_tok(&m, 2, heredoc, out)?;
    group_tok(&m, 3, delimiter, out)?;
    group_tok(&m, 4, heredoc, out)?;
    let outermost = ctx.heredocstack.is_empty();
    let op = s(&g(1)?.1);
    let tolerant = if crystal { op == "<<-" } else { op == "<<-" || op == "<<~" };
    ctx.heredocstack.push((tolerant, s(&g(3)?.1)));
    let (start5, rest) = g(5)?;
    ctx.pos = start5;
    ctx.end = start5 + rest.len();
    let text = m.subject();
    if ctx.heredocstack.len() < 100 {
        out.extend(lexer.run_extended(text, ctx)?);
    } else {
        out.push((ctx.pos, heredoc, s(&rest)));
    }
    ctx.pos = m.end();
    if outermost {
        let stack = ctx.heredocstack.clone();
        for (tolerant, hdname) in stack {
            let mut lines: Vec<(usize, usize)> = Vec::new();
            let mut found = false;
            for lm in line_re().find_iter_from(text, ctx.pos) {
                let line = lm.as_slice();
                let check = if tolerant {
                    crate::units::sinks::pygments::engine::strip_ws(line)
                } else {
                    let end = line.iter().rposition(|c| !uni::is_space(*c)).map_or(0, |k| k + 1);
                    &line[..end]
                };
                if s(check) == hdname {
                    for (a, b) in &lines {
                        out.push((*a, heredoc, s(&text[*a..*b])));
                    }
                    out.push((lm.start(), delimiter, s(line)));
                    ctx.pos = lm.end();
                    found = true;
                    break;
                }
                lines.push((lm.start(), lm.end()));
            }
            if !found {
                for (a, b) in &lines {
                    out.push((*a, t::Error(), s(&text[*a..*b])));
                }
                if let Some((_, b)) = lines.last().filter(|_| !crystal) {
                    ctx.pos = *b;
                }
            }
        }
        ctx.end = text.len();
        ctx.heredocstack.clear();
    }
    Ok(())
}

/// The `intp_regex_callback` and `intp_string_callback` of the Ruby lexer.
fn ruby_intp(lexer: &Lexer, m: M, ctx: &mut Ctx, state: &str, tt: TokenType, out: &mut Vec<Tok>) -> Result<()> {
    group_tok(&m, 1, tt, out)?;
    if let Some((s3, inner)) = m.group(3)? {
        let mut nctx = Ctx::new(inner.len(), 0, vec![state.to_string()]);
        for (i, it, v) in lexer.run_extended(inner, &mut nctx)? {
            out.push((s3 + i, it, v));
        }
    }
    group_tok(&m, 4, tt, out)?;
    ctx.pos = m.end();
    Ok(())
}

fn group_str(m: &M, i: usize) -> Result<String> {
    m.group(i)?
        .map(|(_, v)| s(v))
        .ok_or_else(|| Error::NotImplemented("a token without a value".into()))
}

/// `HttpLexer.header_callback`.
fn http_header(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    if uni::str_lower(&group_str(&m, 1)?) == "content-type" {
        let raw = ure::codepoints(&group_str(&m, 5)?);
        let mut ct: Vec<u32> = crate::units::sinks::pygments::engine::strip_ws(&raw).to_vec();
        if let Some(k) = ct.iter().position(|c| *c == 0x3B) {
            ct = crate::units::sinks::pygments::engine::strip_ws(&ct[..k]).to_vec();
        }
        lexer.state.borrow_mut().content_type = Some(s(&ct));
    }
    let types = [t::NameAttribute(), t::Text(), t::Operator(), t::Text(), t::Literal(), t::Text()];
    for (k, tt) in types.iter().enumerate() {
        group_tok(&m, k + 1, *tt, out)?;
    }
    Ok(())
}

/// `HttpLexer.content_callback`.
fn http_content(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    let content_type = lexer.state.borrow().content_type.clone();
    let content = m.text();
    let offset = m.start();
    if let Some(ct) = content_type.filter(|c| !c.is_empty()) {
        let mut candidates = vec![ct.clone()];
        if ct.contains('+') {
            static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
            let re = RE.get_or_init(|| Regex::compile(r"^(.*)/.*\+(.*)$", 0).unwrap());
            let cps = ure::codepoints(&ct);
            let general = match re.search(&cps, 0, usize::MAX) {
                Some(g) => {
                    let mut v = cps[..g.start()].to_vec();
                    v.extend_from_slice(g.group(1).unwrap_or(&[]));
                    v.push(0x2F);
                    v.extend_from_slice(g.group(2).unwrap_or(&[]));
                    v.extend_from_slice(&cps[g.end()..]);
                    s(&v)
                }
                None => ct.clone(),
            };
            candidates.push(general);
        }
        for c in candidates {
            if let Ok(sub) = crate::units::sinks::pygments::get_lexer_for_mimetype(&c) {
                for (i, tt, v) in sub.get_tokens_unprocessed(content, None)? {
                    out.push((offset + i, tt, v));
                }
                return Ok(());
            }
        }
    }
    out.push((offset, t::Text(), s(content)));
    Ok(())
}

/// `MIMELexer.get_bodypart_tokens`.
fn mime_bodypart(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let other = || Ok(vec![(0, t::Other(), s(text))]);
    let (content_type, cte, level) = {
        let st = lexer.state.borrow();
        (st.content_type.clone(), st.content_transfer_encoding.clone(), st.max_nested_level)
    };
    let Some(content_type) = content_type.filter(|c| !c.is_empty()) else { return other() };
    if crate::units::sinks::pygments::engine::strip_ws(text).is_empty() {
        return other();
    }
    if let Some(cte) = cte.filter(|c| !c.is_empty()) {
        if !matches!(cte.as_str(), "8bit" | "7bit" | "quoted-printable") {
            return other();
        }
    }
    if level == 0 {
        return other();
    }
    let Ok(sub) = crate::units::sinks::pygments::get_lexer_for_mimetype(&content_type) else { return other() };
    if sub.class.mro.iter().any(|c| *c == lexer.class.key) {
        sub.state.borrow_mut().max_nested_level = level - 1;
    }
    sub.get_tokens_unprocessed(text, None)
}

/// `MIMELexer.get_body_tokens`.
fn mime_body(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    let mut pos_body_start = m.start();
    let mut body: &[u32] = m.text();
    match body.first() {
        Some(&0x0A) => {
            out.push((pos_body_start, t::Whitespace(), "\n".into()));
            pos_body_start += 1;
            body = &body[1..];
        }
        Some(_) => {}
        None => return Err(Error::Index("string index out of range".into())),
    }
    let (content_type, boundary) = {
        let st = lexer.state.borrow();
        (st.content_type.clone().unwrap_or_default(), st.boundary.clone())
    };
    let boundary = match boundary.filter(|b| !b.is_empty()) {
        Some(b) if content_type.starts_with("multipart") => b,
        _ => {
            for (i, tt, v) in mime_bodypart(lexer, body)? {
                out.push((pos_body_start + i, tt, v));
            }
            return Ok(());
        }
    };
    let pattern = format!("^--{}(--)?\n", crate::units::sinks::pygments::re_escape(&boundary));
    let matcher = Regex::compile(&pattern, ure::MULTILINE)?;
    let delimiter = TokenType::new("Literal.String.Delimiter");
    let (mut pos_part_start, pos_iter_start) = match matcher.search(body, 0, usize::MAX) {
        Some(first) => {
            out.push((pos_body_start, t::Text(), s(&body[..first.start()])));
            out.push((pos_body_start + first.end(), delimiter, first.text()));
            (pos_body_start + first.end(), first.end())
        }
        None => (pos_body_start, 0),
    };
    for bm in matcher.find_iter_from(body, pos_iter_start) {
        let lpos_start = pos_part_start - pos_body_start;
        let lpos_end = bm.start();
        let part = crate::units::sinks::pygments::engine::py_slice(body, lpos_start as isize, Some(lpos_end as isize));
        for (i, tt, v) in mime_bodypart(lexer, part)? {
            out.push((pos_part_start + i, tt, v));
        }
        out.push((pos_body_start + lpos_end, delimiter, bm.text()));
        pos_part_start = pos_body_start + bm.end();
    }
    let lpos_start = pos_part_start - pos_body_start;
    if lpos_start != body.len() {
        out.push((pos_part_start, t::Text(), s(&body[lpos_start.min(body.len())..])));
    }
    Ok(())
}

fn mime_callback(lexer: &Lexer, name: &str, m: M, out: &mut Vec<Tok>) -> Result<()> {
    match name {
        "MIMELexer.get_header_tokens" => {
            let field = group_str(&m, 1)?;
            let lower = uni::str_lower(&field);
            if lower == "content-type" || lower == "content-transfer-encoding" {
                let start1 = m.group(1)?.map_or(0, |(st, _)| st);
                out.push((start1, t::NameTag(), format!("{}:", field)));
                group_tok(&m, 2, t::Whitespace(), out)?;
                let (start2, g2) = m.group(2)?.unwrap_or((0, &[]));
                let pos = start2 + g2.len();
                let body = m.group(3)?.map(|(_, v)| v).unwrap_or(&[]);
                let stack = vec!["root".to_string(), lower];
                for (i, tt, v) in lexer.run_regex(body, Some(&stack))? {
                    out.push((pos + i, tt, v));
                }
            } else {
                out.push((m.start(), t::Comment(), s(m.text())));
            }
            Ok(())
        }
        "MIMELexer.get_body_tokens" => mime_body(lexer, m, out),
        "MIMELexer.store_content_type" => {
            lexer.state.borrow_mut().content_type = Some(group_str(&m, 1)?);
            let start1 = m.group(1)?.map_or(0, |(st, _)| st);
            let prefix = start1 - m.start();
            out.push((m.start(), t::Whitespace(), s(&m.text()[..prefix])));
            group_tok(&m, 2, t::NameLabel(), out)?;
            let (start2, g2) = m.group(2)?.unwrap_or((0, &[]));
            out.push((start2 + g2.len(), TokenType::new("Literal.String.Delimiter"), "/".into()));
            group_tok(&m, 3, t::NameLabel(), out)
        }
        "MIMELexer.get_content_type_subtokens" => {
            let types = [t::Text(), t::Whitespace(), t::NameAttribute(), t::Operator(), t::String()];
            for (k, tt) in types.iter().enumerate() {
                group_tok(&m, k + 1, *tt, out)?;
            }
            if uni::str_lower(&group_str(&m, 3)?) == "boundary" {
                let raw = ure::codepoints(&group_str(&m, 5)?);
                let mut b = crate::units::sinks::pygments::engine::strip_ws(&raw);
                if b.is_empty() {
                    return Err(Error::Index("string index out of range".into()));
                }
                if b[0] == 0x22 && b[b.len() - 1] == 0x22 {
                    b = crate::units::sinks::pygments::engine::py_slice(b, 1, Some(-1));
                }
                lexer.state.borrow_mut().boundary = Some(s(b));
            }
            Ok(())
        }
        "MIMELexer.store_content_transfer_encoding" => {
            let g0 = s(m.text());
            lexer.state.borrow_mut().content_transfer_encoding = Some(uni::str_lower(&g0));
            out.push((m.start(), t::NameConstant(), g0));
            Ok(())
        }
        _ => Err(Error::NotImplemented(format!("the Pygments callback {} is not ported", name))),
    }
}

/// `_indentation` and `_starts_block` of `pygments.lexers.css`, used by the indentation based
/// lexers (Sass, Haml, Scaml, Slim, Pug).
fn indentation_callback(name: &str, closure: &JVal, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    if name == "_indentation" {
        let indentation = m.text().to_vec();
        out.push((m.start(), t::Whitespace(), s(&indentation)));
        ctx.pos = m.end();
        let nested = match (&ctx.block_state, &ctx.block_indentation) {
            (Some(state), Some(bi)) if !state.is_empty() => {
                indentation.starts_with(bi) && indentation != *bi
            }
            _ => false,
        };
        ctx.last_indentation = Some(indentation);
        if nested {
            let state = ctx.block_state.clone().unwrap();
            ctx.stack.push(state);
        } else {
            ctx.block_state = None;
            ctx.block_indentation = None;
            ctx.stack.push("content".into());
        }
        return Ok(());
    }
    let token = closure_token(closure, "token")?;
    let state = closure.get("state").map(JVal::str).unwrap_or_default();
    out.push((m.start(), token, s(m.text())));
    ctx.block_indentation = Some(ctx.last_indentation.clone().unwrap_or_default());
    ctx.block_state = Some(state);
    ctx.pos = m.end();
    Ok(())
}

/// `word_callback` of the Rebol and Red lexers, from the extracted chain of tests.
fn word_rules(name: &str, m: M, out: &mut Vec<Tok>) -> Result<()> {
    let rules = data()
        .word_rules
        .get(name)
        .ok_or_else(|| Error::NotImplemented(format!("the rules of {} are not dumped", name)))?;
    let word = m.text();
    for (pattern, tt) in rules {
        let hit = match pattern {
            Some(p) => Regex::new(p, 0)?.match_at(word, 0, usize::MAX).is_some(),
            None => true,
        };
        if hit {
            out.push((m.start(), *tt, s(word)));
            break;
        }
    }
    Ok(())
}

fn sml_callback(lexer: &Lexer, name: &str, m: M, out: &mut Vec<Tok>) -> Result<()> {
    let alnum = attr_set(lexer, "alphanumid_reserved")?;
    let symbolic = attr_set(lexer, "symbolicid_reserved")?;
    let g1 = group_str(&m, 1)?;
    let start1 = m.group(1)?.map_or(0, |(st, _)| st);
    match name {
        "SMLLexer.long_id_callback" => {
            let tt = if alnum.contains(&g1) { t::Error() } else { t::NameNamespace() };
            out.push((start1, tt, g1));
            group_tok(&m, 2, t::Punctuation(), out)?;
        }
        "SMLLexer.end_id_callback" => {
            let tt = if alnum.contains(&g1) || symbolic.contains(&g1) { t::Error() } else { t::Name() };
            out.push((start1, tt, g1));
        }
        _ => {
            let tt = if alnum.contains(&g1) {
                t::KeywordReserved()
            } else if symbolic.contains(&g1) {
                t::Punctuation()
            } else {
                t::Name()
            };
            out.push((start1, tt, g1));
        }
    }
    Ok(())
}

/// `UrbiscriptLexer.blob_callback`.
fn urbi_blob(m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    let before = m.group(1)?.map(|(_, v)| v).unwrap_or(&[]);
    let blob_start = m.group(2)?.map(|(_, v)| v).unwrap_or(&[]);
    let size = m.group(3)?.map(|(_, v)| v).unwrap_or(&[]);
    let text = m.subject();
    out.push((m.start(), t::String(), s(before)));
    ctx.pos += before.len();
    let blob_end = if size.len() <= text.len().to_string().len() {
        m.end() + s(size).parse::<usize>().unwrap_or(0)
    } else {
        text.len()
    };
    if blob_end >= text.len() || text[blob_end] != 0x29 {
        let result = format!("\\B({})(", s(size));
        let n = result.chars().count();
        out.push((m.start(), t::String(), result));
        ctx.pos += n;
        return Ok(());
    }
    let mut blob = blob_start.to_vec();
    blob.extend_from_slice(&text[m.end()..blob_end]);
    blob.push(0x29);
    out.push((m.start(), t::StringEscape(), s(&blob)));
    ctx.pos = blob_end + 1;
    Ok(())
}

fn lexer_for_block(lexer: &Lexer, name: &str) -> Result<Option<Lexer>> {
    if !lexer.bool_opt("handlecodeblocks", true)? {
        return Ok(None);
    }
    let name = s(crate::units::sinks::pygments::engine::strip_ws(&ure::codepoints(name)));
    match crate::units::sinks::pygments::get_lexer_by_name(&name) {
        Ok(lx) => Ok(Some(lx)),
        Err(Error::NotImplemented(w)) => Err(Error::NotImplemented(w)),
        Err(_) => Ok(None),
    }
}

/// `RstLexer._handle_sourcecode`.
fn rst_sourcecode(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    let types = [t::Punctuation(), t::Text(), t::OperatorWord(), t::Punctuation(), t::Text(), t::Keyword(), t::Text()];
    for (k, tt) in types.iter().enumerate() {
        group_tok(&m, k + 1, *tt, out)?;
    }
    let sub = lexer_for_block(lexer, &group_str(&m, 6)?)?;
    let g = |i: usize| -> Result<Vec<u32>> { Ok(m.group(i)?.map(|(_, v)| v.to_vec()).unwrap_or_default()) };
    let indention = g(8)?;
    let mut code = indention.clone();
    code.extend(g(9)?);
    code.extend(g(10)?);
    code.extend(g(11)?);
    let start8 = m.group(8)?.map_or(0, |(st, _)| st);
    let Some(sub) = sub else {
        out.push((start8, t::String(), s(&code)));
        return Ok(());
    };
    let mut ins: Vec<(usize, Vec<Tok>)> = Vec::new();
    let mut body: Vec<u32> = Vec::new();
    let full = s(&code);
    for line in splitlines_keepends(&full) {
        let cps = ure::codepoints(line);
        if cps.len() > indention.len() {
            ins.push((body.len(), vec![(0, t::Text(), s(&cps[..indention.len()]))]));
            body.extend_from_slice(&cps[indention.len()..]);
        } else {
            body.extend_from_slice(&cps);
        }
    }
    for (i, tt, v) in do_insertions(ins, sub.get_tokens_unprocessed(&body, None)?) {
        out.push((i + start8, tt, v));
    }
    Ok(())
}

/// `TiddlyWiki5Lexer._handle_codeblock` and `_handle_cssblock`.
fn tiddly_block(lexer: &Lexer, m: M, css: bool, out: &mut Vec<Tok>) -> Result<()> {
    group_tok(&m, 1, t::String(), out)?;
    group_tok(&m, 2, t::String(), out)?;
    let (code_group, sub) = if css {
        (3, lexer_for_block(lexer, "css")?)
    } else {
        group_tok(&m, 3, t::Text(), out)?;
        (4, lexer_for_block(lexer, &group_str(&m, 2)?)?)
    };
    let (start, code) = m.group(code_group)?.ok_or_else(|| Error::NotImplemented("a token without a value".into()))?;
    let Some(sub) = sub else {
        out.push((start, t::String(), s(code)));
        return Ok(());
    };
    for (i, tt, v) in sub.get_tokens_unprocessed(code, None)? {
        out.push((i + start, tt, v));
    }
    group_tok(&m, code_group + 1, t::String(), out)
}

/// `WikitextLexer.handle_syntaxhighlight` and `handle_score`; called through `bygroups`, so
/// the match is a pseudo match.
fn wikitext_block(lexer: &Lexer, m: M, score: bool, out: &mut Vec<Tok>) -> Result<()> {
    static LANG: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let lang_re = compiled(&LANG, r#"\blang=("|'|)(\w+)(\1)"#, 0);
    let content_all = m.text();
    let attr_stack = vec!["root".to_string(), "attr".to_string()];
    let mut start = 0;
    let index = loop {
        let found = content_all[start.min(content_all.len())..].iter().position(|c| *c == 0x3E).map(|k| k + start);
        match found {
            None => break None,
            Some(index) => {
                let before = crate::units::sinks::pygments::engine::py_slice(content_all, index as isize - 2, Some(index as isize));
                if before != [0x2D, 0x2D] {
                    break Some(index);
                }
                start = index + 1;
            }
        }
    };
    let Some(index) = index else {
        out.extend(lexer.run_regex(content_all, Some(&attr_stack))?);
        return Ok(());
    };
    let attr = &content_all[..index];
    let content = &content_all[index + 1..];
    out.extend(lexer.run_regex(attr, Some(&attr_stack))?);
    out.push((m.start() + index, t::Punctuation(), ">".into()));
    let lang = lang_re.find_iter(attr).last().map(|lm| lm.group_text(2).unwrap_or_default());
    if score {
        let lang = lang.unwrap_or_else(|| "lilypond".into());
        if lang == "lilypond" {
            out.extend(Lexer::new("LilyPondLexer", Vec::new())?.get_tokens_unprocessed(content, None)?);
        } else {
            out.push((m.start() + index + 1, t::Text(), s(content)));
        }
        return Ok(());
    }
    let sub = match lang {
        Some(lang) => match crate::units::sinks::pygments::get_lexer_by_name(&lang) {
            Ok(lx) => Some(lx),
            Err(Error::NotImplemented(w)) => return Err(Error::NotImplemented(w)),
            Err(_) => None,
        },
        None => None,
    };
    match sub {
        None => out.push((m.start() + index + 1, t::Text(), s(content))),
        Some(sub) => out.extend(sub.get_tokens_unprocessed(content, None)?),
    }
    Ok(())
}

/// `ArturoLexer.handle_annotated_strings`.
fn arturo_annotated(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    group_tok(&m, 1, t::StringDouble(), out)?;
    group_tok(&m, 2, TokenType::new("Literal.String.Interpol"), out)?;
    group_tok(&m, 3, TokenType::new("Literal.String.Interpol"), out)?;
    group_tok(&m, 4, t::Whitespace(), out)?;
    let sub = if lexer.bool_opt("handle_annotateds", true)? {
        let name = s(crate::units::sinks::pygments::engine::strip_ws(&ure::codepoints(&group_str(&m, 3)?)));
        match crate::units::sinks::pygments::get_lexer_by_name(&name) {
            Ok(lx) => Some(lx),
            Err(Error::NotImplemented(w)) => return Err(Error::NotImplemented(w)),
            Err(_) => None,
        }
    } else {
        None
    };
    let (start5, code) = m.group(5)?.ok_or_else(|| Error::NotImplemented("a token without a value".into()))?;
    match sub {
        // Python yields the code itself in place of the index here
        None => out.push((start5, t::String(), s(code))),
        Some(sub) => out.extend(sub.get_tokens_unprocessed(code, None)?),
    }
    group_tok(&m, 6, t::StringDouble(), out)
}

/// `FortranFixedLexer._lex_fortran`.
fn fortran_fixed(m: M, out: &mut Vec<Tok>) -> Result<()> {
    let lexer = Lexer::new("FortranLexer", Vec::new())?;
    let mut text = m.text().to_vec();
    text.push(0x0A);
    for (i, tt, v) in lexer.get_tokens_unprocessed(&text, None)? {
        let v = v.replace('\n', "");
        if !v.is_empty() {
            out.push((i, tt, v));
        }
    }
    Ok(())
}

/// `NotmuchLexer._highlight_code`.
fn notmuch_code(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    let code = m.group(1)?.map(|(_, v)| v).unwrap_or(&[]);
    let body_lexer = get_opt(&lexer.options, "body_lexer").filter(|v| v.truthy()).map(JVal::str);
    let sub = match body_lexer {
        Some(name) => crate::units::sinks::pygments::get_lexer_by_name(&name),
        None => crate::units::sinks::pygments::analyse::guess_lexer(crate::units::sinks::pygments::engine::strip_ws(code)),
    };
    let sub = match sub {
        Ok(sub) => sub,
        Err(Error::NotImplemented(what)) => return Err(Error::NotImplemented(what)),
        Err(_) => crate::units::sinks::pygments::get_lexer_by_name("text")?,
    };
    out.extend(sub.get_tokens_unprocessed(code, None)?);
    Ok(())
}

/// `MapleLexer.delayed_callback`.
fn maple_delayed(lexer: &Lexer, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    group_tok(&m, 1, t::Punctuation(), out)?;
    let (start2, g2) = m.group(2)?.ok_or_else(|| Error::NotImplemented("a token without a value".into()))?;
    ctx.pos = start2;
    let orig_end = ctx.end;
    ctx.end = start2 + g2.len();
    out.extend(lexer.run_extended(m.subject(), ctx)?);
    out.push((start2 + g2.len(), t::Punctuation(), group_str(&m, 1)?));
    ctx.pos = m.end();
    ctx.end = orig_end;
    Ok(())
}

/// The port of a Python callback in a token table.
pub fn callback(lexer: &Lexer, name: &str, closure: &JVal, m: M, ctx: Option<&mut Ctx>, out: &mut Vec<Tok>) -> Option<Result<()>> {
    if name.starts_with("YamlLexer.") {
        return Some(need_ctx(ctx).and_then(|ctx| yaml(name, closure, m, ctx, out)));
    }
    if name.starts_with("MIMELexer.") {
        return Some(mime_callback(lexer, name, m, out));
    }
    if name.starts_with("XQueryLexer.") {
        return Some(need_ctx(ctx).and_then(|ctx| xquery_callback(name, m, ctx, out)));
    }
    if name == "_indentation" || name == "_starts_block.<locals>.callback" {
        return Some(need_ctx(ctx).and_then(|ctx| indentation_callback(name, closure, m, ctx, out)));
    }
    Some(match name {
        "HttpLexer.header_callback" => http_header(lexer, m, out),
        "RebolLexer.word_callback" | "RedLexer.word_callback" => word_rules(name, m, out),
        "SMLLexer.long_id_callback" | "SMLLexer.end_id_callback" | "SMLLexer.id_callback" => {
            sml_callback(lexer, name, m, out)
        }
        "Dasm16Lexer.guess_identifier" => (|| {
            let registers = attr_set(lexer, "REGISTERS")?;
            let ident = s(m.text());
            let tt = if registers.contains(&uni::str_upper(&ident)) { t::NameVariable() } else { t::NameLabel() };
            out.push((m.start(), tt, ident));
            Ok(())
        })(),
        "UrbiscriptLexer.blob_callback" => need_ctx(ctx).and_then(|ctx| urbi_blob(m, ctx, out)),
        "MapleLexer.delayed_callback" => need_ctx(ctx).and_then(|ctx| maple_delayed(lexer, m, ctx, out)),
        "FortranFixedLexer._lex_fortran" => fortran_fixed(m, out),
        "language_callback" => postgres_language(lexer, m, out),
        "RstLexer._handle_sourcecode" => rst_sourcecode(lexer, m, out),
        "ArturoLexer.handle_annotated_strings" => arturo_annotated(lexer, m, out),
        "SlashLanguageLexer.right_angle_bracket" => need_ctx(ctx).map(|ctx| {
            if ctx.stack.len() > 1 && ctx.stack[ctx.stack.len() - 2] == "string" {
                ctx.stack.pop();
            }
            out.push((m.start(), TokenType::new("Literal.String.Interpol"), "}".into()));
            ctx.pos = m.end();
        }),
        "TiddlyWiki5Lexer._handle_codeblock" => tiddly_block(lexer, m, false, out),
        "TiddlyWiki5Lexer._handle_cssblock" => tiddly_block(lexer, m, true, out),
        "WikitextLexer.handle_syntaxhighlight" => wikitext_block(lexer, m, false, out),
        "WikitextLexer.handle_score" => wikitext_block(lexer, m, true, out),
        "NotmuchLexer._highlight_code" => notmuch_code(lexer, m, out),
        "BibTeXLexer.open_brace_callback" => need_ctx(ctx).map(|ctx| {
            ctx.opening_brace = Some(m.text().to_vec());
            out.push((m.start(), t::Punctuation(), s(m.text())));
            ctx.pos = m.end();
        }),
        "BibTeXLexer.close_brace_callback" => need_ctx(ctx).and_then(|ctx| {
            let closing = m.text();
            let Some(opening) = ctx.opening_brace.take() else {
                return Err(Error::Value("'LexerContext' object has no attribute 'opening_brace'".into()));
            };
            let bad = (opening == [0x7B] && closing != [0x7D]) || (opening == [0x28] && closing != [0x29]);
            out.push((m.start(), if bad { t::Error() } else { t::Punctuation() }, s(closing)));
            ctx.pos = m.end();
            Ok(())
        }),
        "HttpLexer.continuous_header_callback" => (|| {
            group_tok(&m, 1, t::Text(), out)?;
            group_tok(&m, 2, t::Literal(), out)?;
            group_tok(&m, 3, t::Text(), out)
        })(),
        "HttpLexer.content_callback" => http_content(lexer, m, out),
        "EmailHeaderLexer.get_x_header_tokens" => (|| {
            if lexer.bool_opt("highlight-X-header", false)? {
                group_tok(&m, 1, t::NameTag(), out)?;
                let body = m.group(2)?.map(|(_, v)| v).unwrap_or(&[]);
                let stack = vec!["root".to_string(), "header".to_string()];
                out.extend(lexer.run_regex(body, Some(&stack))?);
            } else {
                group_tok(&m, 1, t::CommentSpecial(), out)?;
                group_tok(&m, 2, t::CommentMultiline(), out)?;
            }
            Ok(())
        })(),
        "RubyLexer.heredoc_callback" => need_ctx(ctx).and_then(|ctx| ruby_heredoc(lexer, m, ctx, out, false)),
        "CrystalLexer.heredoc_callback" => need_ctx(ctx).and_then(|ctx| ruby_heredoc(lexer, m, ctx, out, true)),
        "TerraformLexer.heredoc_callback" => need_ctx(ctx).and_then(|ctx| terraform_heredoc(m, ctx, out)),
        "RubyLexer.gen_rubystrings_rules.<locals>.intp_regex_callback" => need_ctx(ctx)
            .and_then(|ctx| ruby_intp(lexer, m, ctx, "interpolated-regex", TokenType::new("Literal.String.Regex"), out)),
        "RubyLexer.gen_rubystrings_rules.<locals>.intp_string_callback" => {
            need_ctx(ctx).and_then(|ctx| ruby_intp(lexer, m, ctx, "interpolated-string", t::StringOther(), out))
        }
        "SchemeLexer.decimal_cb" => {
            let text = m.text();
            let tt = if text.contains(&0x2E) { t::NumberFloat() } else { t::NumberInteger() };
            out.push((m.start(), tt, ure::to_string(text)));
            Ok(())
        }
        "MarkdownLexer._handle_codeblock" => markdown_codeblock(lexer, m, out),
        "CsoundOrchestraLexer.opcode_name_callback" | "CsoundOrchestraLexer.name_callback" => csound_callback(name, m, out),
        "HaxeLexer.preproc_callback" => need_ctx(ctx).and_then(|ctx| haxe_preproc(m, ctx, out)),
        "Perl6Lexer.brackets_callback.<locals>.callback" => {
            need_ctx(ctx).and_then(|ctx| perl6_brackets(lexer, closure, m, ctx, out))
        }
        "Perl6Lexer.opening_brace_callback" | "Perl6Lexer.closing_brace_callback" | "Perl6Lexer.embedded_perl6_callback" => {
            need_ctx(ctx).and_then(|ctx| perl6_braces(name, m, ctx, out))
        }
        "SnowballLexer._string.<locals>.callback" => need_ctx(ctx)
            .and_then(|ctx| snowball_string(lexer, closure_bool(closure, "do_string_first"), m, ctx, out)),
        "SnowballLexer._stringescapes" => need_ctx(ctx).and_then(|ctx| snowball_escapes(lexer, m, ctx, out)),
        _ => return None,
    })
}

fn markdown_codeblock(lexer: &Lexer, m: M, out: &mut Vec<Tok>) -> Result<()> {
    let group = |name: &str| -> Result<Option<(usize, String)>> {
        Ok(m.named(name)?.map(|(s, v)| (s, ure::to_string(v))))
    };
    let push = |out: &mut Vec<Tok>, g: Option<(usize, String)>, tt: TokenType| {
        // a group that did not participate yields `(-1, tt, None)` in Python; such tokens do
        // not occur for the groups that are always present
        if let Some((s, v)) = g {
            out.push((s, tt, v));
        }
    };
    let backtick = TokenType::new("Literal.String.Backtick");
    push(out, group("initial")?, backtick);
    let lang = group("lang")?;
    push(out, lang.clone(), backtick);
    if group("afterlang")?.is_some() {
        push(out, group("whitespace")?, t::Whitespace());
        push(out, group("extra")?, t::Text());
    }
    push(out, group("newline")?, t::Whitespace());
    let mut sub = None;
    if lexer.bool_opt("handlecodeblocks", true)? {
        let name = lang.as_ref().map(|(_, v)| ure::to_string(crate::units::sinks::pygments::engine::strip_ws(&ure::codepoints(v)))).unwrap_or_default();
        sub = crate::units::sinks::pygments::get_lexer_by_name(&name).ok();
    }
    let code = m.named("code")?;
    match (sub, code) {
        (None, Some((s, v))) => out.push((s, t::String(), ure::to_string(v))),
        (Some(sub), Some((s, v))) => {
            for (i, tt, val) in sub.get_tokens_unprocessed(v, None)? {
                out.push((i + s, tt, val));
            }
        }
        _ => {}
    }
    if let Some((s, v)) = group("terminator")? {
        if !v.is_empty() {
            out.push((s, backtick, v));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Class attributes that lexers mutate

/// The class attributes that lexers mutate while they lex: `CsoundOrchestraLexer.user_defined_opcodes`,
/// `HaxeLexer.preproc_stack` and `XQueryLexer.xquery_parse_state`. In Pygments they are shared by
/// all instances, so their state leaks from one highlighted text to the next in the same process
/// (temp/bugs/misc2.md); here they are reset at the start of every top-level run, which is what
/// Pygments computes in a fresh process.
#[derive(Default)]
struct ClassState {
    csound_opcodes: HashSet<String>,
    haxe_preproc: Vec<Vec<String>>,
    xquery: Vec<String>,
}

thread_local! {
    static CLASS_STATE: std::cell::RefCell<ClassState> = std::cell::RefCell::new(ClassState::default());
}

pub fn reset_class_state() {
    CLASS_STATE.with(|st| *st.borrow_mut() = ClassState::default());
}

fn with_state<R>(f: impl FnOnce(&mut ClassState) -> R) -> R {
    CLASS_STATE.with(|st| f(&mut st.borrow_mut()))
}

fn pop_error() -> Error {
    Error::Index("pop from empty list".into())
}

// ------------------------------------------------------------------------------------------------
// Csound

/// `CsoundOrchestraLexer.opcode_name_callback` and `name_callback`.
fn csound_callback(name: &str, m: M, out: &mut Vec<Tok>) -> Result<()> {
    if name == "CsoundOrchestraLexer.opcode_name_callback" {
        let opcode = s(m.text());
        with_state(|st| st.csound_opcodes.insert(opcode.clone()));
        out.push((m.start(), t::NameFunction(), opcode));
        return Ok(());
    }
    let name_cp = m.group(1)?.map(|(_, v)| v).unwrap_or(&[]);
    let name = s(name_cp);
    let mut builtin = false;
    for set in ["OPCODES", "DEPRECATED_OPCODES", "REMOVED_OPCODES"] {
        builtin = builtin || global_set(&format!("pygments.lexers._csound_builtins:{}", set))?.contains(&name);
    }
    let mut annotation = t::KeywordType();
    if builtin {
        out.push((m.start(), t::NameBuiltin(), name));
    } else if with_state(|st| st.csound_opcodes.contains(&name)) {
        out.push((m.start(), t::NameFunction(), name));
    } else {
        annotation = t::Name();
        static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let re = compiled(&RE, r"^(g?[afikSw])(\w+)", 0);
        match re.search(name_cp, 0, usize::MAX) {
            Some(nm) => {
                // the positions are relative to the name, as in Pygments (temp/bugs/misc2.md)
                out.push((nm.span(1).map_or(0, |x| x.0), t::KeywordType(), nm.group_text(1).unwrap_or_default()));
                out.push((nm.span(2).map_or(0, |x| x.0), t::Name(), nm.group_text(2).unwrap_or_default()));
            }
            None => out.push((m.start(), t::Name(), name)),
        }
    }
    if let Some((s2, g2)) = m.group(2)? {
        if !g2.is_empty() {
            out.push((s2, t::Punctuation(), s(g2)));
            group_tok(&m, 3, annotation, out)?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Haxe

/// `HaxeLexer.preproc_callback`.
fn haxe_preproc(m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    let proc = group_str(&m, 2)?;
    match proc.as_str() {
        "if" => with_state(|st| st.haxe_preproc.push(ctx.stack.clone())),
        "else" | "elseif" => {
            if let Some(top) = with_state(|st| st.haxe_preproc.last().cloned()) {
                ctx.stack = top;
            }
        }
        "end" => {
            with_state(|st| st.haxe_preproc.pop());
        }
        _ => {}
    }
    if proc == "if" || proc == "elseif" {
        ctx.stack.push("preproc-expr".into());
    }
    if proc == "error" {
        ctx.stack.push("preproc-error".into());
    }
    out.push((m.start(), t::CommentPreproc(), format!("#{}", proc)));
    ctx.pos = m.end();
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Perl 6

/// `str.find(needle, start)`.
fn py_find(hay: &[u32], needle: &[u32], start: usize) -> Option<usize> {
    if start > hay.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(start);
    }
    hay[start..].windows(needle.len()).position(|w| w == needle).map(|k| k + start)
}

/// `re.escape` on code points.
fn re_escape_cp(text: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for &c in text {
        if char::from_u32(c).is_some_and(|c| "()[]{}?*+-|^$\\.&~# \t\n\r\x0b\x0c".contains(c)) {
            out.push(0x5C);
        }
        out.push(c);
    }
    out
}

/// `Perl6Lexer.brackets_callback(token_class)`.
fn perl6_brackets(lexer: &Lexer, closure: &JVal, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    let tt = closure_token(closure, "token_class")?;
    let text = m.subject();
    let len = text.len();
    let (ds, opening) = m
        .named("delimiter")?
        .ok_or_else(|| Error::Type("'NoneType' object is not subscriptable".into()))?;
    let n = opening.len();
    let adverbs = m.named("adverbs").ok().flatten().map(|(_, v)| v);
    let closer: Option<Vec<u32>> = match attr(lexer, "PERL6_BRACKETS")? {
        JVal::Dict(items) => items
            .iter()
            .find(|(k, _)| k.chars().map(|c| c as u32).eq(std::iter::once(opening[0])))
            .map(|(_, v)| match v {
                JVal::Str(c) => c.clone(),
                _ => Vec::new(),
            }),
        _ => None,
    };
    let mut end_pos: isize = match closer {
        None => py_find(text, opening, ds + n).map_or(-1, |k| k as isize),
        Some(c) => {
            let closing: Vec<u32> = c.repeat(n);
            let mut nesting = 1;
            let mut search = ds;
            let mut next_close = len;
            while nesting > 0 {
                let next_open = py_find(text, opening, search + n);
                match py_find(text, &closing, search + n) {
                    None => {
                        next_close = len;
                        nesting = 0;
                    }
                    Some(close) => {
                        next_close = close;
                        match next_open {
                            Some(open) if open < close => {
                                nesting += 1;
                                search = open;
                            }
                            _ => {
                                nesting -= 1;
                                search = close;
                            }
                        }
                    }
                }
            }
            next_close as isize
        }
    };
    if end_pos < 0 {
        end_pos = len as isize;
    }
    let mut end_pos = end_pos as usize;
    if let Some(adverbs) = adverbs {
        static TO: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        if compiled(&TO, r":to\b", 0).search(adverbs, 0, usize::MAX).is_some() {
            let terminator = crate::units::sinks::pygments::engine::py_slice(text, (ds + n) as isize, Some(end_pos as isize));
            let mut pattern = ure::codepoints(r"^\s*");
            pattern.extend(re_escape_cp(terminator));
            pattern.extend(ure::codepoints(r"\s*$"));
            let rx = Regex::new(&pattern, ure::MULTILINE)?;
            let rest = &text[end_pos.min(len)..];
            match rx.search(rest, 0, usize::MAX) {
                Some(h) => end_pos += h.end(),
                None => end_pos = len,
            }
        }
    }
    let stop = (end_pos + n).min(len);
    out.push((m.start(), tt, s(&text[m.start().min(stop)..stop])));
    // Python may set a position past the end of the text here; no rule matches there either
    ctx.pos = stop;
    Ok(())
}

fn perl6_nesting(ctx: &mut Ctx) -> Result<&mut i64> {
    ctx.perl6_token_nesting_level
        .as_mut()
        .ok_or_else(|| Error::Value("'LexerContext' object has no attribute 'perl6_token_nesting_level'".into()))
}

/// `opening_brace_callback`, `closing_brace_callback` and `embedded_perl6_callback` of Perl 6.
fn perl6_braces(name: &str, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    if name == "Perl6Lexer.embedded_perl6_callback" {
        ctx.perl6_token_nesting_level = Some(1);
    }
    out.push((m.start(), t::Text(), s(m.text())));
    ctx.pos = m.end();
    let n = ctx.stack.len();
    let below_token = n > 2 && ctx.stack[n - 2] == "token";
    match name {
        "Perl6Lexer.opening_brace_callback" if below_token => *perl6_nesting(ctx)? += 1,
        "Perl6Lexer.closing_brace_callback" if below_token => {
            let level = perl6_nesting(ctx)?;
            *level -= 1;
            if *level == 0 {
                ctx.stack.pop();
            }
        }
        "Perl6Lexer.embedded_perl6_callback" => ctx.stack.push("root".into()),
        _ => {}
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Snowball

/// `re.compile(rf'([^{re.escape(c)}]*)(.)').match(text, pos)`: the start of the second group and
/// its character.
fn snowball_match(text: &[u32], pos: usize, c: u32) -> Option<(usize, u32)> {
    if pos > text.len() {
        return None;
    }
    match text[pos..].iter().position(|x| *x == c) {
        Some(k) => Some((pos + k, c)),
        None => (pos..text.len()).rev().find(|k| text[*k] != 0x0A).map(|k| (k, text[k])),
    }
}

/// `SnowballLexer._string(do_string_first)`.
fn snowball_string(lexer: &Lexer, do_string_first: bool, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    let (start_c, end_c) = {
        let st = lexer.state.borrow();
        let first = |v: &Option<Vec<u32>>| v.as_ref().and_then(|v| v.first().copied()).unwrap_or(0x27);
        (first(&st.snowball_start), first(&st.snowball_end))
    };
    let fail = || Error::Value("'NoneType' object has no attribute 'start'".into());
    let s0 = m.start();
    let text = m.text();
    let mut pos = 0;
    let mut do_string = do_string_first;
    let mut last_end = 0;
    while pos < text.len() {
        if do_string {
            let (k, ch) = snowball_match(text, pos, start_c).ok_or_else(fail)?;
            out.push((s0 + pos, t::StringSingle(), s(&text[pos..k])));
            if ch == 0x27 {
                out.push((s0 + k, t::StringSingle(), "'".into()));
                pop_state(ctx)?;
                last_end = k + 1;
                break;
            }
            out.push((s0 + k, t::StringEscape(), s(&[ch])));
            pos = k + 1;
        }
        let (k, ch) = snowball_match(text, pos, end_c).ok_or_else(fail)?;
        out.push((s0 + pos, t::StringEscape(), s(&text[pos..=k])));
        last_end = k + 1;
        if ch != end_c {
            *ctx.stack.last_mut().ok_or_else(|| Error::Index("list assignment index out of range".into()))? = "escape".into();
            break;
        }
        pos = k + 1;
        do_string = true;
    }
    ctx.pos = s0 + last_end;
    Ok(())
}

/// `SnowballLexer._stringescapes`.
fn snowball_escapes(lexer: &Lexer, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    {
        let mut st = lexer.state.borrow_mut();
        st.snowball_start = m.group(3)?.map(|(_, v)| v.to_vec());
        st.snowball_end = m.group(5)?.map(|(_, v)| v.to_vec());
    }
    let action = Action::ByGroups(vec![
        Action::Token(t::KeywordReserved()),
        Action::Token(t::Whitespace()),
        Action::Token(t::StringEscape()),
        Action::Token(t::Whitespace()),
        Action::Token(t::StringEscape()),
    ]);
    lexer.run_action(&action, m, Some(ctx), out)
}

// ------------------------------------------------------------------------------------------------
// XQuery

const XQUERY_CALLBACKS: &[&str] = &[
    "operator_root_callback",
    "popstate_callback",
    "popstate_kindtest_callback",
    "popstate_tag_callback",
    "popstate_xmlcomment_callback",
    "punctuation_root_callback",
    "pushstate_element_content_cdata_section_callback",
    "pushstate_element_content_processing_instruction_callback",
    "pushstate_element_content_starttag_callback",
    "pushstate_element_content_xmlcomment_callback",
    "pushstate_kindtest_callback",
    "pushstate_occurrenceindicator_kindtest_callback",
    "pushstate_operator_attribute_callback",
    "pushstate_operator_cdata_section_callback",
    "pushstate_operator_kindtest_callback",
    "pushstate_operator_kindtestforpi_callback",
    "pushstate_operator_map_callback",
    "pushstate_operator_order_callback",
    "pushstate_operator_processing_instruction_callback",
    "pushstate_operator_root_callback",
    "pushstate_operator_root_construct_callback",
    "pushstate_operator_root_validate",
    "pushstate_operator_root_validate_withmode",
    "pushstate_operator_starttag_callback",
    "pushstate_operator_xmlcomment_callback",
    "pushstate_root_callback",
];

/// The callbacks of `XQueryLexer`. They yield all their groups at the start of the match.
fn xquery_callback(name: &str, m: M, ctx: &mut Ctx, out: &mut Vec<Tok>) -> Result<()> {
    let short = name.strip_prefix("XQueryLexer.").unwrap_or(name);
    let (k, ws, p, tag) = (t::Keyword(), t::Whitespace(), t::Punctuation(), t::NameTag());
    let doc = TokenType::new("Literal.String.Doc");
    let start = m.start();
    let emit = |out: &mut Vec<Tok>, types: &[TokenType]| -> Result<()> {
        for (i, tt) in types.iter().enumerate() {
            out.push((start, *tt, group_str(&m, i + 1)?));
        }
        Ok(())
    };
    let xq_push = |x: &str| with_state(|st| st.xquery.push(x.to_string()));
    let xq_pop = || with_state(|st| st.xquery.pop());
    let root = || vec!["root".to_string()];
    // the tokens, the parse state to push, the context state to push, whether the stack is reset
    type Simple<'a> = (Vec<TokenType>, Option<&'a str>, Option<&'a str>, bool);
    let simple: Option<Simple> = match short {
        "punctuation_root_callback" => Some((vec![p], None, None, true)),
        "operator_root_callback" => Some((vec![t::Operator()], None, None, true)),
        "pushstate_element_content_starttag_callback" => Some((vec![tag], Some("element_content"), Some("start_tag"), false)),
        "pushstate_operator_order_callback" | "pushstate_operator_map_callback" | "pushstate_operator_root_validate" => {
            Some((vec![k, ws, p], Some("operator"), None, true))
        }
        "pushstate_operator_root_validate_withmode" => Some((vec![k, ws, k], Some("operator"), None, true)),
        "pushstate_operator_processing_instruction_callback" => {
            Some((vec![doc], Some("operator"), Some("processing_instruction"), false))
        }
        "pushstate_element_content_processing_instruction_callback" => {
            Some((vec![doc], Some("element_content"), Some("processing_instruction"), false))
        }
        "pushstate_element_content_cdata_section_callback" => {
            Some((vec![doc], Some("element_content"), Some("cdata_section"), false))
        }
        "pushstate_operator_cdata_section_callback" => Some((vec![doc], Some("operator"), Some("cdata_section"), false)),
        "pushstate_element_content_xmlcomment_callback" => {
            Some((vec![doc], Some("element_content"), Some("xml_comment"), false))
        }
        "pushstate_operator_xmlcomment_callback" => Some((vec![doc], Some("operator"), Some("xml_comment"), false)),
        "pushstate_kindtest_callback" => Some((vec![k, ws, p], Some("kindtest"), Some("kindtest"), false)),
        "pushstate_operator_kindtestforpi_callback" => Some((vec![k, ws, p], Some("operator"), Some("kindtestforpi"), false)),
        "pushstate_operator_kindtest_callback" => Some((vec![k, ws, p], Some("operator"), Some("kindtest"), false)),
        "pushstate_occurrenceindicator_kindtest_callback" => {
            Some((vec![tag, ws, p], Some("occurrenceindicator"), Some("kindtest"), false))
        }
        "pushstate_operator_starttag_callback" => Some((vec![tag], Some("operator"), Some("start_tag"), false)),
        "pushstate_operator_root_callback" => Some((vec![p], Some("operator"), None, true)),
        "pushstate_operator_root_construct_callback" => Some((vec![k, ws, p], Some("operator"), None, true)),
        "pushstate_operator_attribute_callback" => Some((vec![t::NameAttribute()], None, Some("operator"), false)),
        _ => None,
    };
    if let Some((types, parse, push, to_root)) = simple {
        emit(out, &types)?;
        if let Some(x) = push {
            ctx.stack.push(x.to_string());
        }
        if to_root {
            ctx.stack = root();
        }
        if let Some(x) = parse {
            xq_push(x);
        }
        ctx.pos = m.end();
        return Ok(());
    }
    match short {
        "popstate_tag_callback" => {
            emit(out, &[tag])?;
            if let Some(x) = xq_pop() {
                ctx.stack.push(x);
            }
        }
        "popstate_xmlcomment_callback" => {
            emit(out, &[doc])?;
            ctx.stack.push(xq_pop().ok_or_else(pop_error)?);
        }
        "popstate_kindtest_callback" => {
            emit(out, &[p])?;
            let next = xq_pop().ok_or_else(pop_error)?;
            let end1 = m.group(1)?.map_or(m.end(), |(s1, v)| s1 + v.len());
            if next == "occurrenceindicator" {
                let g2 = group_str(&m, 2)?;
                if !g2.is_empty() {
                    out.push((start, p, g2));
                    ctx.stack.push("operator".into());
                    ctx.pos = m.end();
                } else {
                    ctx.stack.push("operator".into());
                    ctx.pos = end1;
                }
            } else {
                ctx.stack.push(next);
                ctx.pos = end1;
            }
            return Ok(());
        }
        "popstate_callback" => {
            emit(out, &[p])?;
            if with_state(|st| st.xquery.is_empty()) {
                pop_state(ctx)?;
                if ctx.stack.is_empty() {
                    ctx.stack = root();
                }
            } else if ctx.stack.len() > 1 {
                ctx.stack.push(xq_pop().ok_or_else(pop_error)?);
            } else {
                ctx.stack = root();
            }
        }
        "pushstate_root_callback" => {
            emit(out, &[p])?;
            let cur = ctx.stack.pop().ok_or_else(pop_error)?;
            xq_push(&cur);
            ctx.stack = root();
        }
        _ => return Err(crate::units::sinks::pygments::engine::not_ported(&format!("callback {}", name))),
    }
    ctx.pos = m.end();
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Modula-2

/// `get_list_opt`.
fn list_opt(lexer: &Lexer, name: &str) -> Result<Vec<String>> {
    match get_opt(&lexer.options, name) {
        None => Ok(Vec::new()),
        Some(JVal::Str(v)) => Ok(s(v).split_whitespace().map(str::to_string).collect()),
        Some(JVal::List(items)) => Ok(items.iter().map(JVal::str).collect()),
        Some(_) => Err(Error::Value(format!("Invalid type for option {}; you must give a list value", name))),
    }
}

/// `Modula2Lexer.get_tokens_unprocessed`, with the dialect and style options of `__init__`.
fn modula2(lexer: &Lexer, text: &[u32]) -> Result<Vec<Tok>> {
    let dialects: Vec<String> = attr(lexer, "dialects")?.list().iter().map(JVal::str).collect();
    let all_sets = attr(lexer, "_dialect_sets")?;
    let sets_of = |dialect: &str| -> Result<std::collections::HashMap<String, HashSet<String>>> {
        let entry = all_sets
            .get(dialect)
            .ok_or_else(|| Error::NotImplemented(format!("the Modula-2 dialect {} is not dumped", dialect)))?;
        match entry {
            JVal::Dict(items) => Ok(items.iter().map(|(k, v)| (k.clone(), v.list().iter().map(JVal::str).collect())).collect()),
            _ => Ok(Default::default()),
        }
    };
    // `self.dialects[1:-1]`: the last dialect cannot be selected by the option
    let inner = if dialects.len() >= 2 { &dialects[1..dialects.len() - 1] } else { &[][..] };
    let mut dialect = list_opt(lexer, "dialect")?
        .into_iter()
        .find(|d| inner.contains(d))
        .unwrap_or_else(|| "unknown".to_string());
    let styles = list_opt(lexer, "style")?;
    let algol = styles.iter().any(|x| x == "algol" || x == "algol_nu");
    let treat_adts = lexer.bool_opt("treat_stdlib_adts_as_builtins", true)?;
    let mut sets = sets_of(&dialect)?;
    let mut by_tag = false;
    let (num_oct, num_hex, num_float) = (TokenType::new("Literal.Number.Oct"), t::NumberHex(), t::NumberFloat());
    let plain = |d: &str| d == "unknown" || d == "m2r10" || d == "objm2";
    let mut out = Vec::new();
    for (index, mut tt, mut value) in lexer.run_regex(text, None)? {
        if !by_tag && tt == t::CommentSpecial() {
            let chars: Vec<char> = value.chars().collect();
            let mut indicated = "unknown".to_string();
            if chars.len() > 5 && value.starts_with("(*!") && value.ends_with("*)") {
                let indicator: String = chars[3..chars.len() - 2].iter().collect();
                if dialects.iter().skip(1).any(|d| *d == indicator) {
                    indicated = indicator;
                }
            }
            if indicated != "unknown" {
                dialect = indicated;
                sets = sets_of(&dialect)?;
                by_tag = true;
            }
        }
        let has = |name: &str| sets.get(name).is_some_and(|set| set.contains(&value));
        if tt == t::Name() {
            let mut lower = false;
            if has("reserved_words") {
                tt = t::KeywordReserved();
                lower = true;
            } else if has("builtins") {
                tt = t::NameBuiltin();
                lower = true;
            } else if has("pseudo_builtins") {
                tt = t::NameBuiltinPseudo();
                lower = true;
            } else if has("adts") {
                if !treat_adts {
                    tt = t::NameNamespace();
                } else {
                    tt = t::NameBuiltinPseudo();
                    lower = true;
                }
            } else if has("modules") {
                tt = t::NameNamespace();
            } else if has("types") {
                tt = t::NameClass();
            } else if has("procedures") {
                tt = t::NameFunction();
            } else if has("variables") {
                tt = t::NameVariable();
            } else if has("constants") {
                tt = t::NameConstant();
            }
            if lower && algol {
                value = uni::str_lower(&value);
            }
        } else if tt.is_in(t::Number()) {
            if !plain(&dialect) {
                let head: String = value.chars().take(2).collect();
                if value.contains('\'') || head == "0b" || head == "0x" || head == "0u" {
                    tt = t::Error();
                }
            } else if (dialect == "m2r10" || dialect == "objm2")
                && (tt == num_oct || (tt == num_hex && value.contains('H')) || (tt == num_float && value.contains('E')))
            {
                tt = t::Error();
            }
        } else if tt.is_in(t::Comment()) {
            if tt == t::CommentSingle() && !plain(&dialect) {
                tt = t::Error();
            }
            if tt == t::CommentPreproc() {
                if value.starts_with("<*") && dialect.starts_with("m2pim") {
                    tt = t::Error();
                } else if value.starts_with("(*$") && dialect != "unknown" && !dialect.starts_with("m2pim") {
                    tt = t::CommentMultiline();
                }
            }
        } else {
            if has("lexemes_to_reject") {
                tt = t::Error();
            }
            if algol {
                let sub = match value.as_str() {
                    "#" => Some("\u{2260}"),
                    "<=" => Some("\u{2264}"),
                    ">=" => Some("\u{2265}"),
                    "==" => Some("\u{2261}"),
                    "*." => Some("\u{2022}"),
                    _ => None,
                };
                if let Some(x) = sub {
                    value = x.to_string();
                }
            }
        }
        out.push((index, tt, value));
    }
    Ok(out)
}
